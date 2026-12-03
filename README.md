# authopsy

## Conceito do projeto

O Authopsy é uma ferramenta de linha de comando para analisar logs de autenticação SSH do Linux. Ela organiza tentativas de senha malsucedidas por endereço IP, destaca fontes com muitas falhas ou que tentaram acessar várias contas e aponta horários com atividade acima do padrão observado.

O objetivo é ajudar estudantes e administradores a explorar registros de autenticação e reconhecer sinais que merecem investigação. Os alertas são indicadores simples: não confirmam, por si só, que houve um ataque. O projeto foi preparado como ferramenta didática para a atividade de Extensão Hackerspace, organizada pelo [HackoonSpace](https://hackoonspace.com/).

## Pré-requisitos e recursos utilizados

- Python 3.10 ou superior.
- SQLite, incluído na biblioteca padrão do Python; não é necessário instalar ou iniciar um servidor de banco de dados.
- Bibliotecas padrão do Python: `argparse`, `collections`, `datetime`, `ipaddress`, `math`, `pathlib`, `re` e `sqlite3`.
- Git para obter o código-fonte.
- Arquivo de log SSH para análise. O repositório inclui uma amostra sintética em `data/auth.log`.

Não foram usadas bibliotecas externas ou código de terceiros na implementação.

## Passo a passo

1. O programa lê o arquivo de log linha por linha. Por padrão, usa `data/auth.log`; outro arquivo pode ser informado pela linha de comando.
2. O parser seleciona registros `Failed password`, extrai horário, usuário e IP de origem e valida os campos essenciais. Linhas de autenticação bem-sucedida são ignoradas; registros incompletos ou com IP inválido são contados como malformados.
3. Cada evento aceito é agrupado por endereço IP. O programa compara o número de falhas e a quantidade de nomes de usuário com os limites configurados.
4. As falhas também são agrupadas por hora. O detector compara cada hora com uma linha de base calculada sobre todo o intervalo entre o primeiro e o último evento, incluindo horas sem atividade.
5. Os resultados aparecem no terminal. Se solicitado, o programa também gera um gráfico HTML independente, com horas anômalas destacadas em vermelho.
6. Por padrão, os eventos são salvos em `data/authopsy.sqlite3`. Uma restrição única por arquivo de origem e número da linha evita reimportar a mesma linha ao executar o programa novamente.

Arquivos principais:

- `src/main.py`: parsing, análise, opções de linha de comando e geração do relatório HTML.
- `src/storage.py`: gravação idempotente dos eventos no SQLite.
- `src/schema.sql`: tabela e índices do banco local.
- `data/auth.log`: amostra sintética para demonstração.
- `tests/test_parser.py`: testes do parser.

## Instalação

Clone o repositório e entre na pasta do projeto:

```bash
git clone https://github.com/isitasz/authopsy.git
cd authopsy
```

Não é necessário instalar dependências adicionais. Para criar um ambiente virtual opcional:

```bash
python -m venv .venv
source .venv/bin/activate
```

No Windows, ative o ambiente virtual com:

```powershell
.venv\Scripts\Activate.ps1
```

## Execução

Analise a amostra incluída, salve os eventos no banco local padrão e gere um gráfico:

```bash
python src/main.py --report /tmp/authopsy-demo.html
```

Abra `/tmp/authopsy-demo.html` em um navegador para visualizar o gráfico. A amostra inclui logins aceitos (ignorados), uma linha malformada e uma rajada sintética que deve acionar os alertas.

Para analisar um arquivo real:

```bash
python src/main.py --log-file /var/log/auth.log --report relatorio.html
```

As opções disponíveis incluem:

- `--log-file CAMINHO`: escolhe o arquivo de entrada.
- `--database CAMINHO`: escolhe o arquivo SQLite; o padrão é `data/authopsy.sqlite3`.
- `--no-store`: analisa sem gravar os eventos no banco.
- `--report CAMINHO`: grava o relatório HTML no caminho indicado.
- `--year ANO`: define o ano de timestamps syslog que não incluem ano.
- `--brute-force-threshold N`: define quantas falhas por IP acionam o alerta (padrão: 5).
- `--multiple-user-threshold N`: define quantos usuários distintos por IP acionam o alerta (padrão: 3).

Exemplo sem persistência, usando limites diferentes:

```bash
python src/main.py --log-file /var/log/auth.log --no-store \
  --brute-force-threshold 10 --multiple-user-threshold 4
```

Os timestamps tradicionais do syslog, como `Oct 10 10:01:02`, não incluem ano nem fuso. O programa usa o ano atual e o fuso local da máquina que o executa; os agrupamentos horários são exibidos em UTC. Para um arquivo de outro ano, informe `--year`.

Para executar os testes existentes:

```bash
python -m unittest discover -s tests
```

## Bugs e problemas conhecidos

- O parser cobre tentativas OpenSSH com senha registradas como `Failed password`. Ele não analisa todos os tipos de autenticação SSH, eventos `sudo` ou outros formatos de log.
- O timestamp sem ano recebe o ano informado ou, por padrão, o ano atual. Para arquivos históricos, é necessário fornecer `--year`.
- A regra temporal é heurística e serve para destacar períodos para investigação; ela não substitui uma plataforma de monitoramento ou uma análise de segurança completa.
- A deduplicação usa caminho do arquivo e número da linha. Se um arquivo for truncado ou substituído mantendo o mesmo caminho, linhas novas que reutilizem números antigos podem ser ignoradas pelo banco existente.
- O banco local contém nomes de usuário, IPs e linhas originais dos logs. Arquivos de logs reais podem conter informações sensíveis; mantenha o banco protegido e não o publique. Arquivos `*.sqlite3` e `*.db` estão ignorados pelo Git.
- A amostra do projeto é sintética. A compatibilidade com variações de logs de distribuições diferentes ainda precisa ser conferida com arquivos reais.

## Autores

- PREENCHER AQUI — nome e perfil GitHub de cada integrante do grupo.

## Demais anotações e referências

- Projeto realizado para a atividade de Extensão Hackerspace da Universidade Federal de São Carlos, campus Sorocaba, organizada pelo [HackoonSpace](https://hackoonspace.com/).
- Documentação do módulo [`sqlite3`](https://docs.python.org/3/library/sqlite3.html) do Python.
- Documentação do módulo [`ipaddress`](https://docs.python.org/3/library/ipaddress.html) do Python.
- O banco SQLite e o relatório HTML são criados localmente durante a execução e não precisam ser adicionados ao repositório.

## Imagens e screenshots

Adicione pelo menos três imagens hospedadas neste repositório antes da entrega:

![Execução e alertas no terminal](PREENCHER AQUI)

![Gráfico HTML de tentativas por hora](PREENCHER AQUI)

![Exemplo de registros analisados ou dados persistidos](PREENCHER AQUI)
