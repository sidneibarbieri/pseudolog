# pseudolog: pseudonimização de logs com utilidade medida

Artefato do artigo *What Pseudonymization Preserves in Security Telemetry: Investigation within and
across Sources*, de Sidnei Barbieri, Leonardo Vaz de Meneses e Ágney Lopes Roth
Ferraz.

O artigo mede quais respostas de investigação sobrevivem quando identidades são trocadas em
registros de segurança, e o que um adversário ainda consegue religar. Este repositório traz:

- **uma ferramenta** que troca identidades em exportações de logs, procura o que escapou da troca e
  restaura as respostas dentro da instituição;
- **o código das medidas** do artigo e os resultados agregados;
- **as demonstrações em Lean 4** das propriedades de cada troca.

Os registros reais e o texto dos desafios não estão aqui, por sigilo. Oito fontes fictícias, com
respostas plantadas, permitem executar tudo sem eles, e uma emulação pública de ataque permite repetir
as principais medidas em dados que qualquer pessoa pode baixar.

# Estrutura do readme.md

1. [Selos Considerados](#selos-considerados)
2. [Informações básicas](#informações-básicas)
3. [Dependências](#dependências)
4. [Preocupações com segurança](#preocupações-com-segurança)
5. [Instalação](#instalação)
6. [Teste mínimo](#teste-mínimo)
7. [Uso com os seus logs](#uso-com-os-seus-logs)
8. [Experimentos](#experimentos)
9. [LICENSE](#license)

```text
artifact/tool/              ferramenta, fontes fictícias e demonstração
artifact/challenge_replay/  tratamentos, reexecução dos desafios, vínculos e exposição
artifact/stress/            perguntas geradas, defeitos plantados, vínculos injetados e adversário
artifact/model_reading/     leitura dos registros por dois modelos locais
artifact/public_data/       repetição das medidas na emulação pública APT29
formal/                     demonstrações em Lean 4
```

# Selos Considerados

Disponível, Funcional e Sustentável. O selo de reprodutibilidade completa exigiria os registros
reais. As tabelas e figuras são refeitas a partir dos resultados agregados, e o mesmo código roda
por inteiro com as fontes fictícias.

# Informações básicas

- Sistema: testado em macOS com processador ARM. O código é Python sem partes específicas de sistema.
- Memória: menos de 500 MB. Disco: menos de 1 MB, sem contar o Lean.
- Rede: nenhuma, exceto para instalar o `pytest` e o Lean.
- Tempo: segundos para a demonstração e para cada conjunto de testes.

# Dependências

- Python 3.10 ou mais recente. A ferramenta e as medidas usam só a biblioteca padrão.
- `pytest` 8 ou mais recente, apenas para os testes.
- Lean 4, na versão indicada em `formal/lean-toolchain`, apenas para as demonstrações.

# Preocupações com segurança

A demonstração e os testes não oferecem risco: usam registros inventados em uma pasta temporária.
Com registros reais, a chave e o mapa permitem desfazer a troca e devem ficar na instituição. Em
Linux e macOS, os dois são criados com leitura só para o dono; no Windows, valem as permissões da
pasta escolhida.

`check` recusa registros que ainda mostrem:

- uma identidade conhecida de qualquer fonte, em outra caixa, com acentos codificados de outra forma
  ou colada a um sublinhado;
- endereços IPv4, IPv6 ou físicos (MAC), e-mails e nomes de pastas pessoais;
- termos da instituição, passados em `--terms`.

As mesmas regras valem para nomes de arquivos e de campos. Sem `--show`, a saída traz só fonte, campo
e posição. Um nome que não aparece em nenhum campo de identidade nem nessas regras não é encontrado,
de modo que uma pessoa ainda precisa revisar o texto livre. A troca ignora no texto livre os nomes
com menos de cinco caracteres, e `check` os aponta.

A pseudonimização reduz a exposição direta e não garante anonimato. No artigo, um adversário que
conhece a frequência de cada identidade religa as mais frequentes, que cobrem 67% das ocorrências.

# Instalação

```bash
git clone https://github.com/sidneibarbieri/pseudolog.git
```

```bash
cd pseudolog
```

Não há mais nada a instalar para usar a ferramenta. Para os testes:

```bash
python3 -m venv .venv && .venv/bin/pip install pytest && source .venv/bin/activate
```

# Teste mínimo

Execute na pasta deste README. Leva alguns segundos e não usa rede.

```bash
python3 artifact/tool/demo.py
```

A demonstração cria as fontes fictícias em uma pasta temporária, trata os registros, verifica o
resultado e aplica as medidas do artigo. Espere ver:

1. `REFUSED: 1 of 480 records need review`. A recusa é o resultado correto: um nome de pasta pessoal
   foi plantado em um comando para mostrar o que a troca não alcança.
2. Um comando tratado e o mesmo comando restaurado.
3. Uma tabela em que os dois pseudônimos estáveis mantêm 6 de 6 respostas únicas e a remoção total
   mantém 1 de 6.
4. Uma tabela com as consultas geradas que cada tratamento preserva e as ocorrências que um
   adversário religa pela frequência.

Os números são dos dados fictícios, não do artigo.

# Uso com os seus logs

Cada arquivo é uma fonte, em JSON (lista de registros), JSONL ou CSV, sem campos aninhados.

```bash
python3 artifact/tool/pseudolog.py key chave.secreta
```

```bash
python3 artifact/tool/pseudolog.py treat chave.secreta logs/*.json --out tratados --map mapa.json --fields campos.json
```

```bash
python3 artifact/tool/pseudolog.py check tratados mapa.json --terms termos.txt --reviewed revisados.txt
```

```bash
python3 artifact/tool/pseudolog.py restore mapa.json < resposta.txt
```

| Arquivo | Conteúdo | Pode sair da instituição? |
|---|---|---|
| `chave.secreta` | chave aleatória de 256 bits | não |
| `mapa.json` | substituto e identidade original | não |
| `tratados/` | registros tratados | só depois de `check` e de revisão |
| `campos.json` | lista JSON dos campos que nomeiam alguém, como `["src_ip", "user"]` | - |
| `termos.txt` | termos da instituição, um por linha | não |
| `revisados.txt` | valores lidos e julgados inofensivos, como `root` | não |

Sem `--fields`, valem os doze campos do estudo. Uma fonte sem nenhum dos campos é recusada.

O alcance do substituto é escolhido com `--scope`:

| Opção | O substituto se repete | Quando usar |
|---|---|---|
| `source` (padrão) | dentro da fonte | a investigação usa uma fonte por vez; portas, processos e horários iguais ainda podem ligar as fontes |
| `release` | em todas as fontes, se o nome for escrito igual | é preciso ligar fontes |
| `release-normalized` | em todas as fontes, apesar de maiúsculas e domínio | as fontes escrevem o nome de formas diferentes |
| `record` | em lugar nenhum | nenhum vínculo é necessário |
| `removed` | não há substituto | a identidade não importa |

Com `--labels`, cada endereço ganha dois campos: `<campo>.network`, um código igual para os endereços
da mesma rede /24, e `<campo>.internal`, `yes` ou `no`. Eles respondem a perguntas de rede e de origem
interna sem mostrar o endereço. No artigo, a religação sobe de 67% para 76% das ocorrências; com a
troca que preserva prefixos, sobe para 88%.

Com `release-normalized`, `EMPRESA\ana.lima` e `ana.lima` recebem o mesmo substituto. O ganho tem um
custo: contas de mesmo nome em domínios diferentes também se juntam. A ferramenta diz quantos substitutos reúnem mais de
uma grafia, e `restore` mostra todas.

# Experimentos

## Testes automáticos

```bash
python3 -m pytest -q artifact/tool
```

```bash
python3 -m pytest -q artifact/challenge_replay
```

```bash
python3 -m pytest -q artifact/stress
```

```bash
python3 -m pytest -q artifact/model_reading
```

```bash
python3 -m pytest -q artifact/public_data
```

Esperado: todos passam, cada comando em poucos segundos.

## Reivindicação 1: o comportamento de cada troca está demonstrado

```bash
cd formal && lake build
```

Esperado: `Build completed successfully`. Não há `sorry` nem axiomas acrescentados.

## Reivindicação 2: um pseudônimo estável mantém as respostas, e os demais tratamentos perdem

A demonstração do teste mínimo executa a medida com as fontes fictícias. Os números do artigo estão
em `artifact/challenge_replay/results.json` e `artifact/stress/results.json`. Estes comandos
refazem, a partir deles, os números, as linhas das tabelas e os pontos das figuras em
`paper-sbrc/gerado/`:

```bash
python3 artifact/challenge_replay/render_paper.py
```

```bash
python3 artifact/stress/render_stress.py
```

Com os resultados da Reivindicação 6, este refaz os números da exposição por campo e das junções:

```bash
python3 artifact/stress/render_unit.py
```

As perguntas que leem o conteúdo do valor estão em `artifact/stress/families.py`, e os rótulos que
devolvem parte delas, em `artifact/stress/labels.py`.

## Reivindicação 3: vínculos entre fontes se perdem quando o nome é escrito de formas diferentes

`artifact/stress/links.py` injeta vínculos em nove formatos. O teste
`test_injected_formats_reach_the_expected_tests` mostra, com registros que cabem na tela, quais
formatos cada pseudônimo mantém.

## Reivindicação 4: um marcador novo por registro derruba o acerto de modelos de linguagem

Esta medida complementa o artigo, que não a relata. Os totais por modelo, pergunta e condição estão em `artifact/model_reading/results.json`. Este
comando refaz a tabela a partir deles:

```bash
python3 artifact/model_reading/render_model.py
```

As perguntas e as respostas dos modelos citam registros reais e não são distribuídas. `items.py`
sorteia os itens, `ask.py` consulta os modelos pelo Ollama em 127.0.0.1 e `analyse.py` calcula os
totais. `artifact/model_reading/PROTOCOL.md` traz o protocolo fixado antes da rodada e as emendas.

## Reivindicação 5: consultas geradas acusam defeitos que os desafios não veem

`artifact/stress/mutation.py` planta um defeito por vez em uma publicação correta e repete as medidas.
Os totais dos 1.200 ensaios estão em `artifact/stress/mutation.json`. `test_mutation.py` executa o
mesmo código com registros inventados e confere que a publicação sem defeito não dispara alarme.

## Uso de inteligência artificial

O código de medição foi escrito e revisto com o Claude, da Anthropic, que também apoiou a redação do
artigo. O Codex, da OpenAI, reviu a ferramenta e propôs testes sobre registros fictícios. Os dois
modelos avaliados na leitura dos registros rodaram em máquina local. Os autores respondem por todo o
conteúdo.

## Reivindicação 6: o que se repete em dados públicos

Os dados são os dois dias da emulação APT29 do
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), pasta
`datasets/compound/apt29` (57 MB compactados). É um laboratório, e não produção. O programa lê os
arquivos compactados sem extraí-los; cada dia leva alguns minutos.

```bash
python3 artifact/public_data/apt29.py apt29_evals_day1_manual.zip apt29_evals_day2_manual.zip
```

Esperado: `artifact/public_data/apt29.json` igual ao do repositório. Este comando refaz os números do
artigo:

```bash
python3 artifact/public_data/render_public.py
```

As junções entre Sysmon e Security, com a resposta certa conhecida, e a repetição com outros limites de
registros por tipo de evento:

```bash
python3 artifact/public_data/joins.py apt29_evals_day1_manual.zip apt29_evals_day2_manual.zip
```

```bash
python3 artifact/public_data/caps.py apt29_evals_day1_manual.zip apt29_evals_day2_manual.zip
```

`PROTOCOL-6.md` e `PROTOCOL-8.md` trazem as regras de decisão, fixadas antes de cada execução. Uma delas foi negativa: o custo
do prefixo em ocorrências não se repete. Uma versão anterior
do artigo dizia que o pseudônimo único eleva a religação no laboratório de cerca de 85% para mais de 99%
das ocorrências. Essa diferença vinha de um adversário que ignorava o campo em que a identidade aparece: com o
campo à vista, ele já passa de 99% com um pseudônimo por fonte, e a afirmação foi retirada. A versão 1.3.0
contava uma vez só os registros iguais do mesmo instante e deixava as duas pontas de uma conexão casarem entre si. A
1.3.1 corrige os dois pontos e acrescenta a busca pelo número do processo (Emenda 2 do `PROTOCOL-8.md`).

## Do artigo ao código

| No artigo | Código | Resultado |
|---|---|---|
| Dez tratamentos | `artifact/challenge_replay/treatments.py` | |
| Pseudônimo com rótulos | `artifact/challenge_replay/address_labels.py`, `artifact/stress/labels.py` | `artifact/stress/labels.json` |
| Reexecução dos desafios | `artifact/challenge_replay/replay.py` | `artifact/challenge_replay/results.json` |
| Correlação entre fontes e controle positivo | `artifact/challenge_replay/linkage.py` | mesmo arquivo |
| Exposição e vínculos | `artifact/challenge_replay/exposure.py` | mesmo arquivo |
| Busca do que escapou | `artifact/tool/audit_study.py` | `artifact/tool/audit.json` |
| Propriedades demonstradas | `formal/PseudonymScope.lean` | |
| Consultas geradas por regra | `artifact/stress/queries.py` | `artifact/stress/results.json` |
| Perguntas de conteúdo, relação e outro lugar | `artifact/stress/families.py` | mesmo arquivo |
| Defeitos plantados | `artifact/stress/mutation.py` | `artifact/stress/mutation.json` |
| Adversário refeito | `artifact/stress/observer.py` | `artifact/stress/observer.json` |
| Vínculos injetados | `artifact/stress/links.py` | mesmo arquivo |
| Pseudônimo único preparado | `artifact/stress/prepared.py` | mesmo arquivo |
| Adversário com contagens exatas | `artifact/stress/adversary.py` | mesmo arquivo |
| Adversário com contagens parciais | `artifact/stress/alignment.py` | `artifact/stress/alignment.json` |
| Perguntas de rede em outros tamanhos | `artifact/stress/sizes.py` | `artifact/stress/sizes.json` |
| Desafios contra igual número de consultas | `artifact/stress/matched.py` | `artifact/stress/matched.json` |
| Religação por tipo, código de rede sem código de endereço e prefixo com marca | `artifact/stress/kinds.py` | `artifact/stress/kinds.json` |
| Repetição em dados públicos | `artifact/public_data/apt29.py` | `artifact/public_data/apt29.json` |
| Unidade de exposição, rede acertada e efeito por fonte | `artifact/stress/unit.py` | `artifact/stress/unit.json` |
| Adversário com contagens por campo | `artifact/stress/by_field.py` | `artifact/stress/by_field.json` |
| Junções com resposta conhecida | `artifact/public_data/joins.py` | `artifact/public_data/joins.json` |
| Limite de registros por tipo de evento | `artifact/public_data/caps.py` | `artifact/public_data/caps.json` |

O protocolo dos testes de esforço, com as emendas datadas, está em `artifact/stress/PROTOCOL.md`;
`PROTOCOL-2.md` a `PROTOCOL-5.md` trazem os seguintes, com data e hash em `.stamp`. O 4 e o 5 são
posteriores aos primeiros resultados: acrescentam os rótulos e corrigem o adversário, que passa a
separar endereços de nomes, a escolher a identidade mais frequente de cada grupo e a usar contagens
parciais em todos os tratamentos. O `PROTOCOL-7.md`, também posterior, separa a religação por tipo de
identidade e mede um código de rede publicado sem código por endereço.
`run.py`, `run_stress.py`, `mutation.py`, `observer.py`, `labels.py` e `audit_study.py` produziram os resultados a partir dos registros reais.
Nesta cópia, as fontes têm os nomes do artigo em vez dos apelidos usados na extração. A injeção de
vínculos sorteia pela ordem das fontes, então números refeitos com outros nomes variam no sorteio.

# LICENSE

MIT. Veja [LICENSE](LICENSE).
