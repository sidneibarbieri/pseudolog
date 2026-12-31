# As medidas enxergam uma troca defeituosa? Protocolo fixado antes da execução (2026-12-31)

Motivo: um resultado sem perdas só informa se a medida acusaria uma perda existente. A verdade vem da
construção: um defeito conhecido é plantado em uma publicação correta e cada medida é executada de
novo. Nenhum rótulo é atribuído por pessoa ou por modelo.

## Defeitos plantados

Ponto de partida: a publicação com pseudônimo por fonte. Cada ensaio planta um defeito, alterando o
texto já publicado, sem usar o código da troca. A identidade atingida é sorteada com igual
probabilidade entre as identidades de fonte que admitem o defeito. São 200 ensaios por classe.

1. Juntar: duas identidades da mesma fonte passam a ter o mesmo substituto. A tabela de restauração
   só conhece a primeira.
2. Separar: uma identidade presente em ao menos dois registros recebe outro substituto na segunda
   metade deles. A tabela conhece os dois.
3. Esquecer: uma identidade fica escrita como na entrada em todos os registros.
4. Esquecer o texto livre: o mesmo, só fora dos campos de identidade.
5. Restaurar errado: a tabela troca entre si os donos de dois substitutos da mesma fonte.
6. Alterar campo técnico: o valor de um campo técnico, em um registro sorteado, é trocado por outro
   valor do mesmo campo.

## Medidas

Desafios (algum desfecho muda), consultas geradas (alguma deixa de ser preservada), perguntas de
pivô entre identidades e de sequência (idem) e exposição (alguma identidade legível). Relata-se, por
classe, a porcentagem de ensaios que cada medida acusa e a que alguma acusa. Controle: sem defeito,
nenhuma pode acusar.

Expectativa registrada: os 40 desafios acusam poucos defeitos das classes 1, 2 e 5, porque leem poucas
identidades; as consultas geradas acusam a maioria; a exposição acusa 3 e 4 inteiras, exceto nomes
curtos, que ela conta só em campo próprio; a classe 6 escapa em grande parte, porque os filtros só
usam os dez valores mais frequentes.

## Adversário independente

Um observador recebe os registros publicados, serializados, e uma lista com a contagem de cada
identidade, obtida por busca de texto na entrada, sem o código da troca. Ele associa ao acaso
substitutos e identidades da mesma contagem, 1.000 vezes por fonte. A tabela de restauração só é usada
para conferir os palpites. Compara-se a parcela religada com a calculada por fórmula. Divergência
maior que um ponto percentual é relatada e explicada.

Em populações pequenas inventadas, todas as permutações dos empates são enumeradas e a média precisa
ser igual à fórmula.
