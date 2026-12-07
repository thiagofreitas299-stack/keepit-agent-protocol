import os
os.environ["KEEPIT_API_KEYS"] = "chave-teste:free,chave-pro:pro"
os.environ["KEEPIT_RATE_FAILED_AUTH_PER_IP"] = "3"
from fastapi.testclient import TestClient
from api import main

c = TestClient(main.app)
BODY = {"chave": "a@b.com", "nome_recebedor": "Loja", "cidade": "Rio", "valor": 10}


def test_sem_chave_401_ou_422():
    assert c.post("/api/v1/skills/pix", json=BODY).status_code in (401, 422)


def test_chave_invalida_bloqueia_por_tentativas():
    main._hits.clear()
    codes = [c.post("/api/v1/skills/pix", json=BODY, headers={"X-API-Key": f"x{i}"}).status_code for i in range(6)]
    assert codes[0] == 401 and 429 in codes


def test_chave_valida_ok_e_qr_codificado():
    main._hits.clear()
    r = c.post("/api/v1/skills/pix", json=BODY, headers={"X-API-Key": "chave-teste"})
    assert r.status_code == 200
    assert "&" not in r.json()["qr_code_url"].split("data=")[1].split("&size")[0]


def test_cota_do_plano_e_aplicada():
    main._hits.clear()
    main.VALID_API_KEYS["chave-teste"]["calls_used"] = main.VALID_API_KEYS["chave-teste"]["calls_limit"]
    r = c.post("/api/v1/skills/pix", json=BODY, headers={"X-API-Key": "chave-teste"})
    assert r.status_code == 402


def test_validacao_de_entrada():
    main._hits.clear()
    ruim = dict(BODY, chave="x" * 500)
    assert c.post("/api/v1/skills/pix", json=ruim, headers={"X-API-Key": "chave-pro"}).status_code == 422


def test_oauth_exchange_fechado_sem_admin():
    main._hits.clear()
    assert c.get("/oauth-exchange?code=abc").status_code in (403, 429)


def test_cabecalhos_de_seguranca():
    r = c.get("/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
