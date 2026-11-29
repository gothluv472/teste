# Countdown · site com servidor grátis (Cloudflare Workers)

Roda no plano **grátis** do Cloudflare: não dorme, não perde dados e não pede cartão.
- Contas, pedidos, pagamentos e acessos ficam no banco **D1**.
- Arquivos enviados ficam no **KV**.
- O CountBot do "Montar meu site grátis" usa a **IA do Cloudflare (Workers AI)**, que tem uma cota grátis por dia.
- O Cloudflare cria o banco, o KV e a IA sozinho no primeiro deploy.

## Publicar (sem instalar nada no PC)
1. **GitHub:** envie **o conteúdo desta pasta** para um repositório (o `wrangler.jsonc` fica na raiz).
2. **Cloudflare:** crie uma conta grátis em dash.cloudflare.com.
3. **Workers e Pages → Criar → Importar um repositório**, escolha o repositório e clique em **Implantar**.
4. No Worker **countdown → Configurações → Variáveis e segredos → Adicionar**, tipo **Segredo**:
   - `GOTH_SENHA` = a senha do login **goth** (mínimo 8 caracteres). **Obrigatório.**
5. O site fica em `https://countdown.SEU-NOME.workers.dev`.

Toda mudança enviada para o GitHub vai para o ar sozinha.

## Login do dev
Em **Minha conta**, usuário `goth` e a senha do segredo `GOTH_SENHA`. Os botões **Autonomia** e **Painel do dev** só aparecem depois desse login.

## Pagamentos
Depois de "Efetuar compra e lançar", o cliente vai para a página de pagamento: dados de cobrança, **Pix** ou **cartão** (com simulação de parcelas e juros).

**Do jeito que está (sem configurar nada):**
- **Pix:** o QR Code sai com a chave **(14) 99706-6920**, o valor do pedido e o nome MATEUS GUTIERRES FERREIRA. O cliente paga e clica em **Já paguei**.
- No **Painel do dev → Pedidos**, aparece "Pagamento informado". Você confere no app do banco se caiu e clica em **Confirmar pagamento** (ou **Não caiu**).
- **Cartão:** o pedido fica como "Aguardando link do cartão". Você manda para o cliente um link de pagamento (por exemplo, o "Link de pagamento" do app do Mercado Pago).

Para trocar a chave, o nome, a cidade ou os juros da simulação, edite a linha `const PAY = {...}` no `public/index.html`.

**Para confirmar sozinho (Mercado Pago):**
1. Crie a conta no Mercado Pago (é grátis abrir; o Mercado Pago cobra uma taxa por venda recebida).
2. Em mercadopago.com.br/developers → **Suas integrações → Criar aplicação** → **Credenciais de produção** → copie o **Access Token**.
3. No Cloudflare, adicione o segredo `MP_ACCESS_TOKEN` com esse token.
Pronto: o Pix passa a ser gerado pelo Mercado Pago e o pedido muda para **Pago** sozinho quando o dinheiro cai. O cartão abre a página segura do Mercado Pago, com parcelamento. O site avisa o Mercado Pago do endereço de notificação automaticamente.
Atenção: com o Mercado Pago ligado, o dinheiro cai na conta do Mercado Pago, não direto na chave do celular.

## Recuperação de senha (por e-mail)
Em "Minha conta" → **Esqueci minha senha**: o cliente confirma o e-mail e recebe um código de 6 números (vale 20 min).
- **Envio automático grátis (Brevo, 300 e-mails por dia):** crie conta em brevo.com, confirme o e-mail remetente em **Remetentes**, gere uma chave em **SMTP e API → Chaves de API** e adicione os segredos `BREVO_API_KEY` e `MAIL_FROM` (ex.: `Countdown <seuemail@gmail.com>`).
- **Enquanto não configurar:** o código aparece no painel do dev, aba **Clientes**, com o botão **Mandar por e-mail**.

## CountBot com IA (Montar meu site grátis)
Funciona sozinho no Cloudflare. Limites: até 60 conversas com IA por dia no site todo (segredo opcional `AI_LIMITE_DIA` para mudar) e 25 por hora por pessoa. Passou disso, o CountBot continua no modo rápido, que entende pedidos simples ("muda a cor para azul", "o WhatsApp é ...", "adiciona perguntas frequentes").

## Limites do plano grátis
100 mil acessos por dia, 5 GB de banco, 1.000 arquivos enviados por dia e a cota diária da IA.

## Testar no PC (opcional)
Com Node instalado: `npm install`, crie `.dev.vars` com `GOTH_SENHA=suasenha` e rode `npm run dev` (a IA precisa de login no Cloudflare: `npx wrangler login`).
