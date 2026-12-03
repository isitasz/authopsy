# authopsy

## Conceito do projeto

O Authopsy é uma ferramenta de linha de comando para analisar logs de autenticação SSH do Linux. Ela organiza tentativas de senha malsucedidas por endereço IP, destaca fontes com muitas falhas ou que tentaram acessar várias contas e aponta horários com atividade acima do padrão observado.

O objetivo é ajudar o usuário a explorar registros de autenticação e reconhecer sinais que merecem investigação. Os alertas são indicadores simples: não confirmam, por si só, que houve um ataque.

## Pré-requisitos e recursos utilizados

- Python 3.10 ou superior;
- SQLite (incluído na biblioteca padrão do Python);
- Bibliotecas padrão do Python: `argparse`, `collections`, `datetime`, `ipaddress`, `math`, `pathlib`, `re` e `sqlite3`;
- Git para obter o código-fonte;
- Arquivo de log SSH para análise. O repositório inclui uma amostra sintética em `data/auth.log`;


## Passo a passo

1. Comecei estudando como os logs de autenticação Linux registram tentativas de conexão SSH para concluir quais eram os campos necessários e distinguir tentativas malsucedidas das bem-sucedidas.
2. A partir dessa pesquisa, defini o primeiro objetivo: ler as falhas de senha SSH, extrair os campos relevantes e contar tentativas por endereço IP.
3. Implementei um parser inicial e depois o refatorei em funções reutilizáveis, usando expressões regulares para extrair os campos.
4. Adicionei a identificação de IPs com muitas falhas e de fontes que tentaram acessar vários usuários, depois tornei os limites configuráveis pelo terminal.
5. Fiz testes automatizados para os casos válidos, inválidos e incompletos, e defini quais dados são essenciais para uma tentativa e quais podiam faltar.
6. Considerei usar PostgreSQL, mas acabei mudando pro SQLite para que o projeto funcione sem servidor. A chave por arquivo e número da linha permite reprocessar um log sem duplicar os mesmos registros.
7. Acrescentei análise por hora e geração de um relatório HTML.
8. Ampliei o log sintético para demonstrar os alertas, entradas ignoradas e registros malformados.

Os principais arquivos implementados foram `src/main.py` (parser, análise, CLI e relatório), `src/storage.py` e `src/schema.sql` (persistência SQLite), `data/auth.log` (amostra sintética) e `tests/test_parser.py` (testes do parser).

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
- Se você não informar o ano desejado, o timestamp sem ano recebe o ano atual por padrão, o que não é muito fiel.
- A regra de tempo serve para destacar períodos para investigação, não substitui uma plataforma de monitoramento ou uma análise de segurança real.
- O banco local contém nomes de usuário, IPs e linhas originais dos logs. Arquivos de logs reais podem conter informações sensíveis. Arquivos `*.sqlite3` e `*.db` estão ignorados pelo Git, mas cuidado.
- A amostra do projeto é sintética. A compatibilidade com variações de logs de distribuições diferentes precisaria ser conferida com dados reais.

## Autores

- [Isabella Camillo](https://github.com/isitasz)

## Demais anotações e referências

- Documentação do módulo [`sqlite3`](https://docs.python.org/3/library/sqlite3.html) do Python.
- Documentação do módulo [`ipaddress`](https://docs.python.org/3/library/ipaddress.html) do Python.
- O banco SQLite e o relatório HTML são criados localmente durante a execução e não precisam ser adicionados ao repositório.

## Imagens e screenshots

Adicione pelo menos três imagens hospedadas neste repositório antes da entrega:


![Exemplo de registros analisados ou dados persistidos](img/log-example.png)

![Execução e alertas no terminal](img/execution.png)

![Gráfico HTML de tentativas por hora](img/graph.png)

