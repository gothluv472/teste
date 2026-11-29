# Site da Countdown com servidor

Contas de clientes, pedidos, painel do dev (login **goth**) e registros em arquivo de texto.

## Rodar no computador
1. Instale o Node.js (nodejs.org).
2. Dê dois cliques em **INICIAR.bat**. O site abre em http://localhost:3000
3. Na primeira vez, a senha temporária do goth aparece no terminal e fica em `data/SENHA_GOTH.txt`.

## Onde ficam os dados (pasta `data/`)
- `logins.txt`: todo login, tentativa errada e conta criada, com data, hora e IP
- `solicitacoes.txt`: toda solicitação recebida, completa, e as mudanças de status
- `db.json`: contas, pedidos, catálogo e textos do site
- `uploads/`: arquivos enviados no chat dos projetos
As senhas nunca são gravadas em texto: só a versão criptografada.

## Publicar no Render
1. Suba esta pasta para um repositório no GitHub (a pasta `data/` fica de fora sozinha).
2. No Render: **New > Blueprint**, escolha o repositório. Ele lê o `render.yaml`.
3. Ele vai pedir **GOTH_SENHA**: digite a senha do login goth (12+ caracteres).
4. O plano Starter com disco guarda os dados para sempre. No plano grátis o Render apaga os arquivos a cada reinício, então use o grátis só para testar.

## Login do dev
Em "Minha conta", usuário **goth** e a senha. No painel, aba **Registro (.txt)**, botão **Baixar registro**.
