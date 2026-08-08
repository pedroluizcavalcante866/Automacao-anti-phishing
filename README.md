# 🛡️ Guardião Anti-Phishing

Uma solução automatizada em Python para monitoramento de caixas de e-mail (IMAP), análise contínua de segurança de links via API do **VirusTotal**, e alertas instantâneos de ameaças via **Telegram**.

---

## 📌 Funcionalidades

- **Monitoramento contínuo:** Conecta-se à caixa de entrada via protocolo IMAP.
- **Extração inteligente:** Identifica e extrai links/URLs presentes no corpo das mensagens.
- **Análise de Ameaças:** Consulta a API do VirusTotal para verificar a reputação das URLs extraídas em tempo real.
- **Notificação em Tempo Real:** Dispara alertas imediatos para um chat/canal no Telegram caso um link suspeito ou malicioso seja detectado.
- **Segurança e Boas Práticas:** Gerenciamento seguro de credenciais e chaves de API utilizando variáveis de ambiente (`.env`).

---

## 🛠️ Tecnologias Utilizadas

- **Python 3.x**
- **IMAPlib / email:** Para conexão e parsing de e-mails.
- **Requests:** Para consumo das APIs REST (VirusTotal e Telegram).
- **Python-dotenv:** Para leitura e isolamento das variáveis de ambiente.

---

## 🚀 Como Executar o Projeto

### Pró-requisitos

- Python 3.8+ instalado.
- Conta no [VirusTotal](https://www.virustotal.com/) para obtenção da API Key.
- Bot criado no Telegram (via [BotFather](https://t.me/botfather)) e ID do chat de destino.

### Passo a Passo

1. **Clone o repositório:**
   ```bash
   git clone [https://github.com/SEU_USUARIO/guardiao-anti-phishing.git](https://github.com/SEU_USUARIO/guardiao-anti-phishing.git)
   cd guardiao-anti-phishing