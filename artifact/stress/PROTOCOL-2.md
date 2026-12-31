# Perguntas em que o pseudônimo estável pode falhar: protocolo fixado antes da execução (2026-12-31)

Motivo: as seis operações da primeira rodada só comparam identidades por igualdade, e uma troca que
não junta nem separa identidades as preserva por teorema. O 100% do pseudônimo estável é, portanto,
uma verificação da implementação e das premissas. As famílias abaixo incluem perguntas que dependem
do conteúdo do valor ou de a troca ter alcançado todo o registro.

## O que a entrada conserva

Verificado antes de fixar as regras, só em contagens. A entrada já veio pseudonimizada por
dicionário e os originais não foram consultados. Nela há redes /24 com mais de um endereço em sete
das oito fontes, e endereços internos e externos juntos em EAP, EDR, IPS, RBMWS e UTM. Parte dos nomes de conta
traz a marca do tratamento anterior, um sublinhado seguido de dígitos hexadecimais; esses nomes ficam
fora da família 3. As respostas de referência são as da entrada. Se a estrutura dela é a da rede de
origem, não se sabe.

## Famílias

Resposta é sempre um conjunto ou uma sequência de posições de registros, exceto nas famílias 6 e 7,
que devolvem identidades. Posições não favorecem tratamento algum: a rede /24 pode acertar sem
devolver o endereço. Os filtros são os da primeira rodada, com ao menos 10 registros.

Partida: o valor mais frequente do campo na seleção (empate em ordem alfabética), lido no primeiro
registro em que aparece. Depois da troca, o analista lê o valor tratado desse mesmo registro.

1. Mesma rede: registros da seleção cujo endereço está na mesma /24 do endereço de partida. Exige
   outro endereço nessa rede.
2. Interna ou externa: registros da seleção com endereço interno. Exige os dois tipos.
3. Convenção de nome: registros cujo nome começa com as mesmas letras, até o primeiro caractere que
   não é letra, com ao menos duas letras. Exige outro nome com esse começo.
4. Pivô em outro campo de identidade: para cada um dos 10 valores mais frequentes de um campo,
   registros da fonte em que ele aparece em outro campo de identidade.
5. Pivô no texto livre: o mesmo, nos campos que não são de identidade.
6. Pivô entre identidades: valores de um segundo campo nos registros que têm o valor de partida.
7. Sequência: os mesmos valores, na ordem do horário, com repetição. Exige três registros e mais de
   um horário.

Nas famílias 4 e 5 a busca ignora maiúsculas e exige palavra inteira. O valor de partida tem ao
menos dois caracteres alfanuméricos. Pergunta com resposta vazia é descartada. Quando o valor tratado
é um código ou uma marca de remoção, rede, tipo de endereço e começo do nome não podem ser lidos, e a
pergunta conta como perdida.

Expectativa registrada: 6 e 7 seguem do teorema para troca estável. 1, 2 e 3 devem falhar no
pseudônimo. 4 e 5 medem o alcance da troca e podem falhar. A família 1 favorece a rede /24 e a troca
que preserva prefixo; a 2 favorece a rede /24.

## Duas linhas de base

- Prefixo preservado: endereços trocados como em Xu et al. (2002), com HMAC-SHA256 no lugar do AES
  para gerar o bit de cada prefixo; nomes viram pseudônimo por fonte.
- Rede /24 com nomes trocados: a rede fica legível e os nomes viram pseudônimo por fonte.

As duas passam por todas as medidas: desafios, consultas geradas, sete famílias, exposição e
adversário. No prefixo preservado, o adversário conhece as frequências e vê, para cada comprimento de
prefixo, quais códigos o compartilham e quantas vezes cada um ocorre.

## Adversário

- Resultado por fonte.
- Curva: o adversário conhece as contagens em 10, 25, 50, 75 e 100% dos registros, sorteados, e ataca
  a publicação inteira por ordem de frequência. Média de 200 sorteios.
- Intervalo de 95% pela reamostragem das oito fontes.

## Valores curtos

Os valores com menos de cinco caracteres que a troca ignora no texto livre são classificados por
regra pública, por valor e campo, dizendo em quantos registros o valor nomeia de fato uma conta.

## Modelos

Uma rotina determinística responde às mesmas perguntas lendo só o trecho tratado. A diferença entre
ela e a entrada é a perda inevitável; a diferença entre ela e o modelo é a do leitor. As respostas são
as já gravadas; nenhum modelo é executado.

Todas as famílias são relatadas, inclusive as que contrariam o texto atual.

**Esclarecimento anterior à execução nos dados (2026-12-31).** Interno é o endereço das faixas 10/8,
172.16/12 e 192.168/16. A biblioteca usada para verificar a entrada também conta faixas de
documentação, o que os testes com registros inventados mostraram.
