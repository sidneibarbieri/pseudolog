# Testes de esforço: protocolo fixado antes da primeira execução (2026-12-30)

Motivo: os 40 desafios têm só 13 perguntas de identidade, nenhum cruza fontes, e o controle por
metades usa sempre o mesmo formato. Os quatro testes abaixo procuram onde cada tratamento falha.
Tudo roda na máquina local e grava apenas contagens.

## 1. Consultas geradas

Para cada fonte e cada campo de identidade, geram-se todas as consultas que obedecem à regra:

- filtro: nenhum, ou igualdade em um campo que não é de identidade nem de horário, para cada um dos
  10 valores mais frequentes desse campo (empate resolvido em ordem alfabética);
- a seleção tem ao menos 10 registros e ao menos 2 identidades distintas no campo lido;
- operação: listar os valores, contar os distintos, o mais frequente, os de ocorrência única, o
  primeiro e o último. As duas últimas só em fontes com mais de um horário distinto;
- consulta cuja resposta na entrada é vazia é descartada.

O valor do filtro é o que aparece na entrada, mesmo que o tratamento reescreva aquele campo. Assim
a premissa de filtro intacto é medida, e não suposta.

Uma consulta está preservada se a resposta tratada, convertida de volta, é igual à da entrada.
A quantidade de itens devolvidos também precisa ser igual: onze códigos para duas contas não
preservam a lista. Substituto que representa duas identidades e marca de remoção não têm conversão. Contagem precisa
ser igual. Relata-se a taxa por tratamento e por operação, com intervalo de 95% por reamostragem de
grupos (fonte, campo lido), porque consultas do mesmo grupo não são independentes, e a menor taxa
entre as fontes.

## 2. Vínculos injetados entre fontes

Em cada ensaio, sorteia-se uma identidade de uma fonte e ela é escrita em um registro de outra, em
um destes formatos: endereço igual; conta igual; conta com outra caixa; conta com domínio antes;
conta com domínio depois; equipamento com sufixo de domínio; endereço só no texto livre; conta só
no texto livre; substituto diferente em cada fonte. São 500 ensaios por formato, com semente fixa.
Mede-se a parcela detectada pelo critério exato e pelo permissivo, os mesmos do estudo, e, para
1, 2, 5, 10 e 20 vínculos de formatos sorteados, a chance de o par de fontes deixar de parecer vazio.

## 3. Consulta entre fontes

Nos mesmos ensaios, pergunta-se se o registro injetado ainda pode ser ligado à identidade de origem
depois do pseudônimo por fonte, do pseudônimo único e do pseudônimo único preparado. O preparado
normaliza o nome antes da troca (minúsculas, sem domínio) e procura no texto livre os nomes de todas
as fontes. Para ele medem-se também os custos nos dados reais: identidades fundidas, desafios e
consultas geradas que mudam, e registros que ainda mostram identidades.

## 4. Adversário com frequências

O adversário conhece as identidades de cada fonte e quantas vezes cada uma ocorre, vê os dados
tratados e associa substitutos a identidades pela frequência; em empate, escolhe ao acaso. No
pseudônimo único, usa as contagens de todas as fontes em conjunto. Identidade legível conta como
religada. Na rede /24, usa a rede. Mede-se a parcela esperada de identidades religadas e a parcela
de ocorrências que elas cobrem. Uma versão mais fraca conhece as contagens em metade dos registros
e ataca a outra metade, por ordem de frequência, em 200 repetições de desempate.

Todos os resultados são relatados, inclusive os que contrariam o texto atual.

**Esclarecimento anterior à execução nos dados (2026-12-30).** Um teste com registros inventados
mostrou que a regra de preservação aceitava uma lista com códigos repetidos para a mesma conta; a
frase sobre a quantidade de itens foi acrescentada. Nenhum resultado dos dados reais existia.

**Ajuste de cálculo (2026-12-30).** As 200 repetições de desempate do adversário parcial variavam
de 39% a 41% das ocorrências; foram trocadas pelo valor esperado exato da mesma regra.

**Correções depois de uma revisão do código por outro modelo, antes de refazer os números
(2026-12-30).** A revisão usou só registros fictícios. (a) O adversário passa a contar apenas o que a
saída tratada mostra: um endereço dentro de um campo de URL trocado por inteiro deixa de contar.
(b) Um vínculo é percebido quando a identidade compartilhada é nova, e não quando a quantidade
aumenta. (c) A chance por par sorteia um par e injeta nele todos os vínculos. (d) As fusões do
pseudônimo preparado são contadas entre todas as fontes, e um substituto que reúne duas grafias em
qualquer fonte não tem conversão. (e) A normalização não corta mais contas com dois pontos
(`ana.a.lima`) nem reduz uma URL ao seu último trecho. (f) O mínimo de dez registros vale também sem
filtro. (g) O intervalo é dado também por operação.

**Segunda revisão do código por outro modelo (2026-12-31).** Também só com registros fictícios. O
detector de endereços passa a ver um IP seguido de ponto final ou depois de `TCP/`. As consultas são
geradas a partir dos campos de todos os registros da fonte, e não só do primeiro. A marca de remoção
nunca conta como vínculo. Nomes de arquivos não contam como registros recusados. A verificação
procura também a forma curta de cada nome. Todas as medidas foram refeitas depois dessas correções.
