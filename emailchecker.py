import base64
import email
from email.header import decode_header
import imaplib
import os
import re
import time
from dotenv import load_dotenv
import requests


load_dotenv()


imap_sv = os.getenv("imap_sv", "imap.gmail.com")
porta_imap = int(os.getenv("porta_imap", 993))
email_user = os.getenv("email_user")
senha_user = os.getenv("senha_user")
virus_total_api_key = os.getenv("virus_total_api_key")

telegram_bot_token = os.getenv("telegram_bot_token")
telegram_chat_id = os.getenv("telegram_chat_id")


def enviar_alerta_telegram(de, assunto, url, detalhes_ameaca):
    """Envia uma notificação formatada diretamente para o Telegram."""
    if not telegram_bot_token or not telegram_chat_id:
        print("Credenciais do Telegram não configuradas no .env")
        return

    mensagem = (
        f"🚨 *AMEAÇA DE PHISHING DETECTADA!*\n\n"
        f"📧 *De:* {de}\n"
        f"📌 *Assunto:* {assunto}\n"
        f"🔗 *URL Suspeita:* `{url}`\n\n"
        f"🛡️ *VirusTotal:* {detalhes_ameaca}\n\n"
        f"⏱️ _Varredura: {time.strftime('%d/%m/%Y %H:%M:%S')}_"
    )

    endpoint = f"https://api.telegram.org/bot{telegram_bot_token}/sendMessage"
    payload = {
        "chat_id": telegram_chat_id,
        "text": mensagem,
        "parse_mode": "Markdown",
    }

    try:
        res = requests.post(endpoint, json=payload)
        if res.status_code == 200:
            print("📱 Alerta enviado para o Telegram com sucesso!")
        else:
            print(f"⚠️ Falha ao enviar para o Telegram: {res.text}")
    except Exception as e:
        print(f"⚠️ Erro de conexão ao enviar para o Telegram: {e}")


def extrair_urls(texto):
    padrao_url = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    urls = re.findall(padrao_url, texto)
    return urls


def verificar_url_virustotal(url):
    """Consulta a reputação de uma URL e retorna (e_phishing: bool, mensagem: str)."""
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    endpoint_get = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": virus_total_api_key}

    try:
        # 1. Tenta buscar no banco de dados do VirusTotal (GET)
        response = requests.get(endpoint_get, headers=headers)

        if response.status_code == 200:
            dados = response.json()
            stats = dados["data"]["attributes"]["last_analysis_stats"]
            maliciosos = stats["malicious"]
            suspeitos = stats["suspicious"]

            if maliciosos > 0 or suspeitos > 0:
                return (
                    True,
                    f"🚨 PERIGO! ({maliciosos} antivírus detectaram ameaça)",
                )
            else:
                return False, "✅ Seguro (Nenhuma ameaça detectada)"

        elif response.status_code == 404:
            # 2. Se a URL é nova, enviamos para análise (POST)
            print("   ↳ URL nova! Solicitando escaneamento no VirusTotal...")
            endpoint_post = "https://www.virustotal.com/api/v3/urls"
            data = {"url": url}

            res_post = requests.post(
                endpoint_post, headers=headers, data=data
            )

            if res_post.status_code == 200:
                analysis_id = res_post.json()["data"]["id"]
                endpoint_analysis = (
                    f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
                )

                print("   ⏳ Aguardando conclusão da análise no VirusTotal...")

                for _ in range(6):
                    time.sleep(5)
                    res_analysis = requests.get(
                        endpoint_analysis, headers=headers
                    )

                    if res_analysis.status_code == 200:
                        data_analysis = res_analysis.json()
                        status = data_analysis["data"]["attributes"]["status"]

                        if status == "completed":
                            stats = data_analysis["data"]["attributes"][
                                "stats"
                            ]
                            maliciosos = stats["malicious"]
                            suspeitos = stats["suspicious"]

                            if maliciosos > 0 or suspeitos > 0:
                                return (
                                    True,
                                    f"🚨 PERIGO! ({maliciosos} antivírus detectaram ameaça)",
                                )
                            else:
                                return False, "✅ Seguro (Nenhuma ameaça detectada)"

                return (
                    False,
                    "⏳ Análise ainda em andamento no VirusTotal (Tente novamente em breve).",
                )
            else:
                return (
                    False,
                    f"⚠️ Erro ao solicitar análise (Status: {res_post.status_code})",
                )
        else:
            return False, f"⚠️ Erro na consulta (Status: {response.status_code})"

    except Exception as e:
        return False, f"❌ Erro de conexão com VirusTotal: {e}"


try:
    print("Conectando no sv imap...")
    mail = imaplib.IMAP4_SSL(imap_sv, porta_imap)
    mail.login(email_user, senha_user)
    print("Conexão deu certo")

    mail.select("INBOX")
    status, response = mail.search(None, "UNSEEN")
    email_ids = response[0].split()

    print(f"Emails não lidos encontrados: {len(email_ids)}")

    for e_id in email_ids:
        status, msg_data = mail.fetch(e_id, "(RFC822)")

        for response_part in msg_data:
            if isinstance(response_part, tuple):
                raw_email = response_part[1]
                msg = email.message_from_bytes(raw_email)

                subject, encoding = decode_header(msg["Subject"])[0]
                if isinstance(subject, bytes):
                    subject = subject.decode(encoding if encoding else "utf-8")

                from_ = msg.get("From")
                print(f"\n Novo email analisado")
                print(f"De: {from_}")
                print(f"Assunto: {subject}")

                body = ""
                if msg.is_multipart():
                    for part in msg.walk():
                        content_type = part.get_content_type()
                        content_disposition = str(
                            part.get("Content-Disposition")
                        )

                        if (
                            content_type == "text/plain"
                            and "attachment" not in content_disposition
                        ):
                            body = part.get_payload(decode=True).decode()
                            break
                else:
                    body = msg.get_payload(decode=True).decode()

                linkls_encontrados = extrair_urls(body)

                print(f"Conteúdo:\n{body.strip()}")
                print(
                    f"Links encontrados no e-mail ({len(linkls_encontrados)}):"
                )

                for link in linkls_encontrados:
                    print(f"Verificando   - {link}")

                    e_phishing, resultado = verificar_url_virustotal(link)
                    print(f"resultado = {resultado}")

                    if e_phishing:
                        enviar_alerta_telegram(from_, subject, link, resultado)

    mail.logout()

except Exception as e:
    print(f"Deu erro na conexão erro:{e}")