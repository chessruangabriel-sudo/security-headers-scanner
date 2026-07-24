"""
scanner.py
Lógica central de análise de headers de segurança HTTP.
Cada header é avaliado, pontuado e comentado com uma recomendação.
"""

import requests
from urllib.parse import urlparse


HEADER_WEIGHTS = {
    "Content-Security-Policy": 20,
    "Strict-Transport-Security": 18,
    "X-Frame-Options": 14,
    "X-Content-Type-Options": 12,
    "Referrer-Policy": 10,
    "Permissions-Policy": 10,
    "Set-Cookie": 16,
}

HEADER_INFO = {
    "Content-Security-Policy": {
        "descricao": "Controla quais origens de scripts, estilos e recursos podem ser carregados na página, prevenindo XSS e injeção de código.",
        "recomendacao": "Defina uma política restritiva, ex: default-src 'self'; script-src 'self'.",
    },
    "Strict-Transport-Security": {
        "descricao": "Força o navegador a usar apenas HTTPS ao acessar o site, prevenindo ataques de downgrade e sequestro de sessão.",
        "recomendacao": "Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "X-Frame-Options": {
        "descricao": "Impede que o site seja carregado dentro de um <iframe> em outro domínio, prevenindo clickjacking.",
        "recomendacao": "Adicione: X-Frame-Options: DENY ou SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "descricao": "Impede que o navegador tente adivinhar o tipo de conteúdo (MIME sniffing), o que pode ser explorado para executar arquivos maliciosos.",
        "recomendacao": "Adicione: X-Content-Type-Options: nosniff",
    },
    "Referrer-Policy": {
        "descricao": "Controla quanta informação de origem é enviada no cabeçalho Referer ao navegar para outro site.",
        "recomendacao": "Adicione: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "descricao": "Controla quais APIs do navegador (câmera, microfone, geolocalização etc.) o site pode usar.",
        "recomendacao": "Adicione: Permissions-Policy: geolocation=(), camera=(), microphone=()",
    },
}


def normalizar_url(url: str) -> str:
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def validar_url(url: str) -> bool:
    parsed = urlparse(url)
    return all([parsed.scheme in ("http", "https"), parsed.netloc])


def analisar_cookies(set_cookie_headers) -> dict:
    if not set_cookie_headers:
        return {
            "presente": False,
            "pontos": HEADER_WEIGHTS["Set-Cookie"],
            "detalhes": "Nenhum cookie definido nesta resposta.",
            "flags": {},
        }

    flags_encontradas = {"Secure": False, "HttpOnly": False, "SameSite": False}
    for cookie in set_cookie_headers:
        cookie_lower = cookie.lower()
        if "secure" in cookie_lower:
            flags_encontradas["Secure"] = True
        if "httponly" in cookie_lower:
            flags_encontradas["HttpOnly"] = True
        if "samesite" in cookie_lower:
            flags_encontradas["SameSite"] = True

    total_flags = sum(flags_encontradas.values())
    pontos = round((total_flags / 3) * HEADER_WEIGHTS["Set-Cookie"])

    return {
        "presente": True,
        "pontos": pontos,
        "detalhes": f"{total_flags}/3 flags de segurança presentes.",
        "flags": flags_encontradas,
    }


def calcular_nota(pontuacao_total: int) -> str:
    if pontuacao_total >= 90:
        return "A+"
    elif pontuacao_total >= 80:
        return "A"
    elif pontuacao_total >= 65:
        return "B"
    elif pontuacao_total >= 50:
        return "C"
    elif pontuacao_total >= 30:
        return "D"
    return "F"


def escanear_url(url_bruta: str) -> dict:
    url = normalizar_url(url_bruta)

    if not validar_url(url):
        return {"erro": "URL inválida. Verifique o formato (ex: exemplo.com)."}

    try:
        resposta = requests.get(
            url,
            timeout=8,
            allow_redirects=True,
            headers={"User-Agent": "SecurityHeadersScanner/1.0"},
        )
    except requests.exceptions.SSLError:
        return {"erro": "Falha no certificado SSL do site."}
    except requests.exceptions.ConnectionError:
        return {"erro": "Não foi possível conectar ao site. Verifique a URL."}
    except requests.exceptions.Timeout:
        return {"erro": "O site demorou demais para responder (timeout)."}
    except requests.exceptions.RequestException as e:
        return {"erro": f"Erro ao acessar o site: {e}"}

    headers = resposta.headers
    resultado_headers = {}
    pontuacao_total = 0

    for nome, info in HEADER_INFO.items():
        presente = nome in headers
        pontos = HEADER_WEIGHTS[nome] if presente else 0
        pontuacao_total += pontos
        resultado_headers[nome] = {
            "presente": presente,
            "valor": headers.get(nome, None),
            "pontos": pontos,
            "peso_maximo": HEADER_WEIGHTS[nome],
            "descricao": info["descricao"],
            "recomendacao": info["recomendacao"],
        }

    set_cookie_headers = resposta.raw.headers.get_all("Set-Cookie") if hasattr(resposta.raw.headers, "get_all") else headers.get("Set-Cookie")
    if isinstance(set_cookie_headers, str):
        set_cookie_headers = [set_cookie_headers]
    cookie_analise = analisar_cookies(set_cookie_headers)
    pontuacao_total += cookie_analise["pontos"]
    nota = calcular_nota(pontuacao_total)

    return {
        "erro": None,
        "url_analisada": url,
        "status_code": resposta.status_code,
        "nota": nota,
        "pontuacao": pontuacao_total,
        "headers_analisados": resultado_headers,
        "cookies": cookie_analise,
        "servidor": headers.get("Server", "Não informado"),
    }