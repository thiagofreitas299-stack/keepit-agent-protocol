"""
KEEPIT Agent Protocol — Servidor Principal
==========================================
API REST com skills PIX (EMV) e CNPJ (BrasilAPI).
Security Gate (NEVEN GUARDIAN), rate limiting, autenticação via API key.
Autor: Thiago Freitas / KEEPIT
Licença: MIT
"""
from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Dict, Any, List
import httpx
import crcmod
import logging
import re
import time
import hashlib
import hmac
import os
from collections import defaultdict, deque
from urllib.parse import quote

# ==========================================
# CONFIGURAÇÃO
# ==========================================
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("keepit")

app = FastAPI(
    title="KEEPIT Agent Protocol",
    description="Skills B2A para agentes de IA operarem no Brasil",
    version="1.0.0",
    contact={"name": "KEEPIT", "url": "https://keepithub.com"},
)

# CORS: a API usa chave em cabecalho (sem cookies), mas nao precisa aceitar qualquer metodo/cabecalho.
# Origens extras via KEEPIT_CORS_ORIGINS="https://a.com,https://b.com". Padrao: "*" so para GET/POST/OPTIONS.
_cors_origins = [o.strip() for o in os.getenv("KEEPIT_CORS_ORIGINS", "*").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    return response

# API Keys validas (em producao: banco de dados + Stripe)
# Lidas do ambiente: KEEPIT_API_KEYS="chave1:free,chave2:pro". Nunca no codigo.
import os as _os
_PLAN_LIMITS = {"free": 100, "pro": 10000}

def _load_api_keys() -> Dict[str, Dict[str, Any]]:
    keys: Dict[str, Dict[str, Any]] = {}
    for item in _os.getenv("KEEPIT_API_KEYS", "").split(","):
        item = item.strip()
        if not item:
            continue
        key, _, plan = item.partition(":")
        plan = plan.strip() or "free"
        keys[key.strip()] = {"plan": plan, "calls_limit": _PLAN_LIMITS.get(plan, 100), "calls_used": 0}
    if not keys:
        logger.warning("KEEPIT_API_KEYS nao configurado: nenhuma API key valida")
    return keys

VALID_API_KEYS = _load_api_keys()

# Rate limiting em memoria (janela deslizante). Em producao com varios workers: Redis.
# Dois limites combinados: por IP (inclusive tentativas de chave invalida) e por chave.
RATE_WINDOW_S = 60
RATE_PER_IP = int(os.getenv("KEEPIT_RATE_PER_IP", "30"))
RATE_FAILED_AUTH_PER_IP = int(os.getenv("KEEPIT_RATE_FAILED_AUTH_PER_IP", "5"))
RATE_PER_KEY = int(os.getenv("KEEPIT_RATE_PER_KEY", "60"))
_hits: Dict[str, deque] = defaultdict(deque)


def _client_ip(request: Request) -> str:
    # Atras do nginx local, o IP real vem em X-Real-IP; so confia nele se a conexao veio do proprio host.
    peer = request.client.host if request.client else "unknown"
    if peer in ("127.0.0.1", "::1"):
        return request.headers.get("x-real-ip", peer)
    return peer


def _allow(bucket: str, limit: int) -> bool:
    now = time.monotonic()
    q = _hits[bucket]
    while q and now - q[0] > RATE_WINDOW_S:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True

# ==========================================
# MODELOS
# ==========================================
class PIXRequest(BaseModel):
    chave: str = Field(..., min_length=1, max_length=77, description="Chave PIX (CPF, CNPJ, email, telefone ou EVP)")
    valor: Optional[float] = Field(None, gt=0, le=1_000_000, description="Valor em BRL (None = valor aberto)")
    nome_recebedor: str = Field(..., min_length=1, max_length=25, description="Nome do recebedor (máx 25 chars)")
    cidade: str = Field(..., min_length=1, max_length=15, description="Cidade do recebedor (máx 15 chars)")
    txid: Optional[str] = Field(None, description="ID da transação (máx 25 chars alfanum)")
    descricao: Optional[str] = Field(None, max_length=72, description="Descrição do pagamento")

class PIXResponse(BaseModel):
    success: bool
    br_code: str
    payload_emv: str
    qr_code_url: str
    txid: str

class CNPJRequest(BaseModel):
    cnpj: str = Field(..., max_length=25, description="CNPJ (apenas números ou formatado)")

class CNPJResponse(BaseModel):
    success: bool
    cnpj: str
    razao_social: str
    nome_fantasia: Optional[str]
    situacao: str
    atividade_principal: str
    endereco: Dict[str, Any]
    capital_social: Optional[float]
    data_abertura: str
    socios: List[Dict[str, Any]]
    raw: Dict[str, Any]

class SkillInfo(BaseModel):
    id: str
    name: str
    description: str
    version: str
    price_free: str
    price_pro: str
    endpoint: str

# ==========================================
# SECURITY GATE (NEVEN GUARDIAN simplificado)
# ==========================================
INJECTION_PATTERNS = [
    r"ignore.{0,20}previous",
    r"forget.{0,20}instructions",
    r"<\|system\|>",
    r"DAN mode",
    r"jailbreak",
    r"rm\s+-rf",
    r"DROP\s+TABLE",
]

def security_gate(data: str) -> bool:
    """Verifica se o input contém tentativas de injeção."""
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, data, re.IGNORECASE):
            logger.warning(f"🚨 NEVEN GUARDIAN bloqueou: pattern={pattern}")
            return False
    return True

# ==========================================
# AUTENTICAÇÃO
# ==========================================
def get_api_key(request: Request, x_api_key: str = Header(..., alias="X-API-Key")):
    ip = _client_ip(request)
    if not _allow(f"ip:{ip}", RATE_PER_IP):
        raise HTTPException(status_code=429, detail="Muitas requisicoes. Tente novamente em instantes.", headers={"Retry-After": str(RATE_WINDOW_S)})
    # Comparacao em tempo constante contra cada chave valida
    matched = None
    for k in VALID_API_KEYS:
        if hmac.compare_digest(k.encode(), x_api_key.encode()):
            matched = k
    if matched is None:
        # Tentativa com chave invalida conta num limite bem menor por IP (anti forca bruta)
        if not _allow(f"fail:{ip}", RATE_FAILED_AUTH_PER_IP):
            raise HTTPException(status_code=429, detail="Muitas tentativas. Tente novamente em instantes.", headers={"Retry-After": str(RATE_WINDOW_S)})
        raise HTTPException(status_code=401, detail="API key inválida. Obtenha em keepithub.com/api-keys")
    if not _allow(f"key:{hashlib.sha256(matched.encode()).hexdigest()[:16]}", RATE_PER_KEY):
        raise HTTPException(status_code=429, detail="Limite de chamadas por minuto atingido.", headers={"Retry-After": str(RATE_WINDOW_S)})
    info = VALID_API_KEYS[matched]
    if info["calls_used"] >= info["calls_limit"]:
        raise HTTPException(status_code=402, detail="Cota do plano esgotada. Veja keepithub.com/api-keys")
    info["calls_used"] += 1
    return info

# ==========================================
# GERADOR PIX EMV (BR Code)
# ==========================================
def _crc16(payload: str) -> str:
    crc_fun = crcmod.mkCrcFun(0x11021, rev=False, initCrc=0xFFFF, xorOut=0x0000)
    return format(crc_fun(payload.encode("utf-8")), "04X")

def _tlv(id_: str, value: str) -> str:
    return f"{id_}{len(value):02d}{value}"

def gerar_pix_emv(chave: str, nome: str, cidade: str, valor: Optional[float] = None,
                   txid: str = "***", descricao: str = "") -> str:
    """Gera o payload PIX no padrão EMV (BR Code)."""
    nome = nome[:25].upper()
    cidade = cidade[:15].upper()
    txid = (txid or "***")[:25]

    # Merchant Account Information (GUI + chave PIX)
    gui = _tlv("00", "BR.GOV.BCB.PIX")
    chave_tlv = _tlv("01", chave)
    if descricao:
        desc_tlv = _tlv("02", descricao[:72])
    else:
        desc_tlv = ""
    mai = _tlv("26", gui + chave_tlv + desc_tlv)

    # Additional Data (txid)
    add_data = _tlv("50", _tlv("05", txid))

    # Montagem do payload (sem CRC)
    payload = (
        _tlv("00", "01")          # Payload Format Indicator
        + _tlv("01", "12")        # Point of Initiation Method (12 = reutilizável)
        + mai                      # Merchant Account Information
        + _tlv("52", "0000")      # Merchant Category Code
        + _tlv("53", "986")       # Transaction Currency (BRL)
        + (_tlv("54", f"{valor:.2f}") if valor else "")  # Transaction Amount
        + _tlv("58", "BR")        # Country Code
        + _tlv("59", nome)        # Merchant Name
        + _tlv("60", cidade)      # Merchant City
        + add_data                 # Additional Data
        + "6304"                   # CRC placeholder
    )

    crc = _crc16(payload)
    return payload + crc

# ==========================================
# ENDPOINTS
# ==========================================
@app.get("/", tags=["Status"])
async def root():
    return {
        "service": "KEEPIT Agent Protocol",
        "version": "1.0.0",
        "status": "operational",
        "skills": ["pix_payload", "cnpj_lookup"],
        "docs": "https://keepithub.com/developers",
        "get_api_key": "https://keepithub.com/api-keys"
    }

@app.get("/api/v1/skills", tags=["Skills"])
async def list_skills():
    """Lista todas as skills disponíveis."""
    return {
        "skills": [
            {
                "id": "pix_payload",
                "name": "PIX Payload Generator",
                "description": "Gera BR Code PIX no padrão EMV para cobranças. Sem regulação BACEN.",
                "version": "1.0.0",
                "price_free": "100 calls/mês grátis",
                "price_pro": "US$49/mês — 10.000 calls",
                "endpoint": "/api/v1/skills/pix"
            },
            {
                "id": "cnpj_lookup",
                "name": "CNPJ Deep Lookup",
                "description": "Consulta profunda de CNPJ na Receita Federal via BrasilAPI.",
                "version": "1.0.0",
                "price_free": "100 calls/mês grátis",
                "price_pro": "US$49/mês — 10.000 calls",
                "endpoint": "/api/v1/skills/cnpj"
            }
        ],
        "total": 2
    }

@app.post("/api/v1/skills/pix", response_model=PIXResponse, tags=["Skills"])
async def gerar_pix(request: PIXRequest, api_key_data: dict = Depends(get_api_key)):
    """
    Gera um payload PIX (BR Code) no padrão EMV.
    
    - Não requer licença BACEN (gera string formatada, não processa pagamento)
    - Funciona com qualquer chave PIX: CPF, CNPJ, email, telefone, EVP
    - Retorna o BR Code para exibir como QR ou copia-e-cola
    """
    # Security Gate
    if not security_gate(str(request.model_dump())):
        raise HTTPException(status_code=400, detail="Input bloqueado pelo NEVEN GUARDIAN")

    txid = request.txid or hashlib.md5(f"{request.chave}{time.time()}".encode()).hexdigest()[:25]
    txid = re.sub(r"[^a-zA-Z0-9]", "", txid)[:25]

    try:
        br_code = gerar_pix_emv(
            chave=request.chave,
            nome=request.nome_recebedor,
            cidade=request.cidade,
            valor=request.valor,
            txid=txid,
            descricao=request.descricao or ""
        )
    except Exception:
        logger.exception("Erro ao gerar PIX")
        raise HTTPException(status_code=500, detail="Erro ao gerar PIX")

    qr_url = f"https://api.qrserver.com/v1/create-qr-code/?data={quote(br_code, safe='')}&size=300x300"

    logger.info(f"✅ PIX gerado | chave={request.chave[:5]}... | valor={request.valor}")

    return PIXResponse(
        success=True,
        br_code=br_code,
        payload_emv=br_code,
        qr_code_url=qr_url,
        txid=txid
    )

@app.post("/api/v1/skills/cnpj", response_model=CNPJResponse, tags=["Skills"])
async def consultar_cnpj(request: CNPJRequest, api_key_data: dict = Depends(get_api_key)):
    """
    Consulta CNPJ na Receita Federal via BrasilAPI.
    
    - Dados públicos, sem regulação
    - Retorna razão social, situação, sócios, endereço, capital social
    """
    # Limpar CNPJ
    cnpj_limpo = re.sub(r"\D", "", request.cnpj)
    if len(cnpj_limpo) != 14:
        raise HTTPException(status_code=400, detail="CNPJ deve ter 14 dígitos")

    # Security Gate
    if not security_gate(cnpj_limpo):
        raise HTTPException(status_code=400, detail="Input bloqueado pelo NEVEN GUARDIAN")

    async with httpx.AsyncClient(timeout=10.0) as client:
        try:
            resp = await client.get(f"https://brasilapi.com.br/api/cnpj/v1/{cnpj_limpo}")
            if resp.status_code == 404:
                raise HTTPException(status_code=404, detail="CNPJ não encontrado na Receita Federal")
            if resp.status_code != 200:
                raise HTTPException(status_code=502, detail="BrasilAPI indisponível")
            data = resp.json()
        except httpx.TimeoutException:
            raise HTTPException(status_code=504, detail="Timeout na consulta à Receita Federal")

    # Formatar endereço
    endereco = {
        "logradouro": data.get("logradouro", ""),
        "numero": data.get("numero", ""),
        "complemento": data.get("complemento", ""),
        "bairro": data.get("bairro", ""),
        "municipio": data.get("municipio", ""),
        "uf": data.get("uf", ""),
        "cep": data.get("cep", ""),
    }

    # Atividade principal
    atividades = data.get("cnae_fiscal_descricao", data.get("atividade_principal", [{}]))
    if isinstance(atividades, list) and atividades:
        ativ_str = atividades[0].get("text", "") if isinstance(atividades[0], dict) else str(atividades[0])
    else:
        ativ_str = str(atividades)

    logger.info(f"✅ CNPJ consultado: {cnpj_limpo[:4]}...{cnpj_limpo[-4:]}")

    return CNPJResponse(
        success=True,
        cnpj=cnpj_limpo,
        razao_social=data.get("razao_social", ""),
        nome_fantasia=data.get("nome_fantasia"),
        situacao=data.get("descricao_situacao_cadastral", data.get("situacao", "")),
        atividade_principal=ativ_str,
        endereco=endereco,
        capital_social=data.get("capital_social"),
        data_abertura=data.get("data_inicio_atividade", ""),
        socios=data.get("qsa", []),
        raw=data
    )

@app.get("/health", tags=["Status"])
async def health():
    return {"status": "ok", "timestamp": time.time(), "service": "KEEPIT Agent Protocol"}

# OAuth exchange endpoint para Instagram
# Credenciais lidas do ambiente (.env local ou variaveis do servidor). Nunca no codigo.
@app.get("/oauth-exchange", tags=["Auth"])
async def oauth_exchange(code: str, request: Request, x_admin_token: str = Header("", alias="X-Admin-Token")):
    """Troca codigo OAuth por token de acesso Instagram. Somente administrador (X-Admin-Token)."""
    admin = os.getenv("KEEPIT_ADMIN_TOKEN", "")
    # Sem token configurado, o endpoint fica desligado. Antes qualquer visitante podia trocar o token salvo.
    if not admin or not hmac.compare_digest(admin.encode(), x_admin_token.encode()):
        if not _allow(f"fail:{_client_ip(request)}", RATE_FAILED_AUTH_PER_IP):
            raise HTTPException(status_code=429, detail="Muitas tentativas.")
        raise HTTPException(status_code=403, detail="Acesso restrito")
    APP_ID = os.getenv("META_APP_ID")
    APP_SECRET = os.getenv("META_APP_SECRET")
    REDIRECT_URI = os.getenv("META_REDIRECT_URI", "https://keepithub.com/oauth/callback")
    TOKEN_PATH = os.getenv("META_TOKEN_PATH", "/tmp/ig_new_token.txt")
    if not APP_ID or not APP_SECRET:
        logger.error("oauth-exchange: META_APP_ID/META_APP_SECRET nao configurados")
        raise HTTPException(status_code=503, detail="OAuth indisponivel: credenciais Meta nao configuradas no servidor")

    async with httpx.AsyncClient() as client:
        resp = await client.get(
            "https://graph.facebook.com/v21.0/oauth/access_token",
            params={
                "client_id": APP_ID,
                "redirect_uri": REDIRECT_URI,
                "client_secret": APP_SECRET,
                "code": code
            }
        )
        data = resp.json()

        if "access_token" in data:
            token = data["access_token"]
            # Tentar fazer long-lived token
            ll_resp = await client.get(
                "https://graph.instagram.com/access_token",
                params={
                    "grant_type": "ig_exchange_token",
                    "client_secret": APP_SECRET,
                    "access_token": token
                }
            )
            ll_data = ll_resp.json()
            final_token = ll_data.get("access_token", token)
            fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(final_token)
            return {"success": True, "token_length": len(final_token), "expires_in_days": ll_data.get("expires_in", 0) // 86400}

        return {"success": False, "error": data.get("error", {})}
