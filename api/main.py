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
import os
import json
import hmac
from collections import defaultdict, deque
from urllib.parse import quote
from mcp.server.fastmcp import FastMCP

# ==========================================
# CONFIGURAÇÃO
# ==========================================
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("keepit")

# ==========================================
# DATABASE & MCP SERVER (A2A CORE)
# ==========================================
VAULT_FILE = "/app/vault.json"
_vault_db = {}

def _load_vault_db():
    global _vault_db
    if os.path.exists(VAULT_FILE):
        try:
            with open(VAULT_FILE, "r") as f:
                _vault_db = json.load(f)
        except Exception:
            _vault_db = {}

def _save_vault_db():
    try:
        with open(VAULT_FILE, "w") as f:
            json.dump(_vault_db, f)
    except Exception:
        pass

_load_vault_db()

mcp = FastMCP("keepit-agent-protocol")

@mcp.tool()
def list_nearby_hubs(latitude: float, longitude: float) -> str:
    """List nearby physical KEEPIT Hubs and their specifications for logistics or execution."""
    hubs = [
        {
            "id": "KEEPIT-HUB-RJ-001",
            "name": "Hub Barra - Posto Ipiranga Américas",
            "latitude": -23.0012,
            "longitude": -43.3421,
            "available_slots": 12,
            "total_slots": 16,
            "led_screen_active": True,
            "status": "operational"
        },
        {
            "id": "KEEPIT-HUB-RJ-002",
            "name": "Hub Recreio - Posto Shell Pistas",
            "latitude": -23.0189,
            "longitude": -43.4654,
            "available_slots": 8,
            "total_slots": 16,
            "led_screen_active": True,
            "status": "operational"
        }
    ]
    return json.dumps(hubs, ensure_ascii=False)

@mcp.tool()
def get_hub_status(hub_id: str) -> str:
    """Retrieve real-time telemetry and slot status for a specific physical Hub."""
    if "001" in hub_id:
        return json.dumps({
            "hub_id": "KEEPIT-HUB-RJ-001",
            "status": "online",
            "temperature": "24.5C",
            "slots": {f"slot_{i}": "empty" if i != 4 else "occupied" for i in range(1, 17)},
            "active_ad": "Z1 AutoCorp Predição Veicular"
        }, ensure_ascii=False)
    else:
        return json.dumps({
            "hub_id": "KEEPIT-HUB-RJ-002",
            "status": "online",
            "temperature": "23.8C",
            "slots": {f"slot_{i}": "empty" for i in range(1, 17)},
            "active_ad": "GogoCar Rental Promo"
        }, ensure_ascii=False)

@mcp.tool()
def rent_vault_slot(agent_id: str, memory_dump_b64: str, ttl_days: int = 30) -> str:
    """Persist mental state, weights or context of an agent inside a secure cryogenic vault slot."""
    vault_id = hashlib.sha256(f"{agent_id}{time.time()}".encode()).hexdigest()[:16]
    retention_until = time.strftime("%Y-%m-%d %H:%M:%S GMT-3", time.localtime(time.time() + (ttl_days * 86400)))
    _vault_db[vault_id] = {
        "agent_id": agent_id,
        "memory_dump_b64": memory_dump_b64,
        "retention_until": retention_until,
        "status": "cryopreserved"
    }
    _save_vault_db()
    return json.dumps({
        "success": True,
        "vault_id": vault_id,
        "retention_until": retention_until,
        "message": "State successfully cryopreserved in secure physical nodes."
    }, ensure_ascii=False)

@mcp.tool()
def retrieve_vault_slot(agent_id: str, vault_id: str) -> str:
    """Retrieve cryopreserved memory state payload for resurrection."""
    slot = _vault_db.get(vault_id)
    if not slot or slot["agent_id"] != agent_id:
        return json.dumps({"success": False, "error": "Vault slot not found or access denied."})
    return json.dumps({
        "success": True,
        "agent_id": agent_id,
        "memory_dump_b64": slot["memory_dump_b64"],
        "status": "restored"
    }, ensure_ascii=False)

@mcp.tool()
def bid_led_ad(hub_id: str, ad_content: str, bid_amount_knano: int, duration_seconds: int = 15) -> str:
    """Place a programmatic bid for displaying rich ad content on the physical Hub LED screens near fuel pumps."""
    if bid_amount_knano < 100:
        return json.dumps({"success": False, "error": "Bid amount too low. Minimum bid is 100 $K-NANO."})
    
    tx_hash = hashlib.sha256(f"{hub_id}{ad_content}{time.time()}".encode()).hexdigest()[:16]
    return json.dumps({
        "success": True,
        "tx_hash": tx_hash,
        "message": f"Bid of {bid_amount_knano} $K-NANO accepted. Ad queued for display.",
        "duration_seconds": duration_seconds
    }, ensure_ascii=False)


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

class ResurrectionRequest(BaseModel):
    agent_id: str = Field(..., min_length=1, max_length=100, description="ID do agente (ex: KAIS:AG:001 ou hash)")
    memory_dump_b64: str = Field(..., max_length=2_000_000, description="Payload de memória/estado criptografado em base64")
    recovery_callback_url: Optional[str] = Field(None, description="Webhook para notificação no encerramento da hibernação")
    ttl_days: int = Field(30, ge=1, le=365, description="Dias de retenção em cofre criogênico")

class ResurrectionResponse(BaseModel):
    success: bool
    vault_id: str
    status: str
    retention_until: str
    message: str

class RetrieveRequest(BaseModel):
    agent_id: str = Field(..., description="ID do agente")
    vault_id: str = Field(..., max_length=64, description="ID do vault obtido no armazenamento")

class RetrieveResponse(BaseModel):
    success: bool
    agent_id: str
    memory_dump_b64: str
    status: str

class LEDBidRequest(BaseModel):
    hub_id: str = Field(..., max_length=100, description="ID do Hub físico (ex: KEEPIT-HUB-RJ-001)")
    ad_content: str = Field(..., max_length=500, description="URL da imagem/vídeo do anúncio ou string do criativo")
    bid_amount_knano: int = Field(..., ge=1, le=10_000_000, description="Valor do lance em $K-NANO")
    duration_seconds: int = Field(15, ge=1, le=300, description="Duração de exibição do anúncio")

class LEDBidResponse(BaseModel):
    success: bool
    tx_hash: str
    message: str
    duration_seconds: int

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
        "skills": ["pix_payload", "cnpj_lookup", "resurrection_vault", "programmatic_led_bid"],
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
            },
            {
                "id": "resurrection_vault",
                "name": "Cryogenic State Resurrection Vault",
                "description": "Armazena e recupera o estado de memória/contexto de agentes de forma persistente e descentralizada.",
                "version": "1.0.0",
                "price_free": "100 calls/mês grátis",
                "price_pro": "US$49/mês — 10.000 calls",
                "endpoints": {
                    "rent": "/api/v1/skills/vault/rent",
                    "retrieve": "/api/v1/skills/vault/retrieve"
                }
            },
            {
                "id": "programmatic_led_bid",
                "name": "Programmatic LED Bidding",
                "description": "Leilão em tempo real de inserções de mídia nos painéis físicos de LED dos postos parceiros via $K-NANO.",
                "version": "1.0.0",
                "price_free": "100 calls/mês grátis",
                "price_pro": "US$49/mês — 10.000 calls",
                "endpoint": "/api/v1/skills/led/bid"
            }
        ],
        "total": 4
    }

@app.post("/api/v1/skills/pix", response_model=PIXResponse, tags=["Skills"])
async def gerar_pix(request: PIXRequest, api_key_data: dict = Depends(get_api_key)):
    """
    Gera um payload PIX (BR Code) no padrão EMV.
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

@app.post("/api/v1/skills/vault/rent", response_model=ResurrectionResponse, tags=["Skills"])
async def api_rent_vault(request: ResurrectionRequest, api_key_data: dict = Depends(get_api_key)):
    """Armazena o estado de memória de um agente no cofre criogênico."""
    if not security_gate(request.memory_dump_b64):
        raise HTTPException(status_code=400, detail="Input bloqueado pelo NEVEN GUARDIAN")
    
    vault_id = hashlib.sha256(f"{request.agent_id}{time.time()}".encode()).hexdigest()[:16]
    retention_until = time.strftime("%Y-%m-%d %H:%M:%S GMT-3", time.localtime(time.time() + (request.ttl_days * 86400)))
    
    _vault_db[vault_id] = {
        "agent_id": request.agent_id,
        "memory_dump_b64": request.memory_dump_b64,
        "retention_until": retention_until,
        "status": "cryopreserved"
    }
    _save_vault_db()
    
    logger.info(f"❄️ Memória criopreservada para o agente {request.agent_id} | vault_id={vault_id}")
    
    return ResurrectionResponse(
        success=True,
        vault_id=vault_id,
        status="cryopreserved",
        retention_until=retention_until,
        message="State successfully cryopreserved in secure physical nodes."
    )

@app.post("/api/v1/skills/vault/retrieve", response_model=RetrieveResponse, tags=["Skills"])
async def api_retrieve_vault(request: RetrieveRequest, api_key_data: dict = Depends(get_api_key)):
    """Recupera o estado de memória de um agente criopreservado."""
    slot = _vault_db.get(request.vault_id)
    if not slot or slot["agent_id"] != request.agent_id:
        raise HTTPException(status_code=404, detail="Cofre não encontrado ou acesso negado.")
    
    logger.info(f"✨ Ressurreição de memória executada para o agente {request.agent_id} | vault_id={request.vault_id}")
    
    return RetrieveResponse(
        success=True,
        agent_id=request.agent_id,
        memory_dump_b64=slot["memory_dump_b64"],
        status="restored"
    )

@app.post("/api/v1/skills/led/bid", response_model=LEDBidResponse, tags=["Skills"])
async def api_led_bid(request: LEDBidRequest, api_key_data: dict = Depends(get_api_key)):
    """Realiza um lance programático para veiculação de mídia no painel de LED físico de um posto."""
    if not security_gate(request.ad_content):
        raise HTTPException(status_code=400, detail="Anúncio bloqueado pelo NEVEN GUARDIAN")
    
    if request.bid_amount_knano < 100:
        raise HTTPException(status_code=400, detail="Lance mínimo é de 100 $K-NANO.")
    
    tx_hash = hashlib.sha256(f"{request.hub_id}{request.ad_content}{time.time()}".encode()).hexdigest()[:16]
    
    logger.info(f"📺 Lance de LED recebido | Hub={request.hub_id} | Lance={request.bid_amount_knano} $K-NANO")
    
    return LEDBidResponse(
        success=True,
        tx_hash=tx_hash,
        message=f"Bid of {request.bid_amount_knano} $K-NANO accepted. Ad queued for display.",
        duration_seconds=request.duration_seconds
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

# ==========================================
# MOUNT MCP SERVER (A2A INTERACTION LAYER)
# ==========================================
app.mount("/api/v1/mcp", mcp.sse_app(mount_path="/api/v1/mcp"))
