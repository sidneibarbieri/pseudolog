# Quanto custa publicar só o rótulo que a pergunta usa? Protocolo fixado antes da execução (2026-12-31)

Motivo: preservar prefixos devolve as perguntas de rede e eleva a religação de 54% para 88% das
ocorrências (resultado já conhecido ao escrever este protocolo). A discussão do artigo recomendava um
rótulo no lugar do prefixo sem medir o que ele expõe.

## Publicações comparadas

Todas partem do pseudônimo por fonte e acrescentam, ao lado de cada endereço, um rótulo:

1. `internal`: interno ou externo (faixas da RFC 1918).
2. `network`: um código por rede /24, calculado com a chave da instituição, sem a rede legível.
3. `both`: os dois.

Por construção, `internal` responde às 75 perguntas de faixa interna e `network` às 272 de rede. O
teste confere isso agrupando os endereços da entrada pelo rótulo.

## Adversário

O mesmo da Seção 6.2: conhece a contagem exata de cada identidade por fonte e a rede verdadeira de
cada uma. Vê, para cada substituto, a contagem, o rótulo interno e as contagens dos substitutos com o
mesmo código de rede. Empates são resolvidos ao acaso. Medidas: identidades e ocorrências religadas,
com intervalo que reamostra as fontes.

Expectativa registrada: `internal` acrescenta menos de cinco pontos às ocorrências; `network` fica
entre o pseudônimo por fonte e o prefixo preservado. Os três são relatados, qualquer que seja o
resultado.

## Emenda 1 (2026-12-31, depois da primeira execução)

A expectativa sobre `internal` falhou: as ocorrências religadas foram de 54% para 68%. Metade do salto
estava em uma fonte cujos endereços são todos internos, onde o rótulo não informa nada. A diferença
vinha de outro lugar: só endereços recebem rótulo, e isso separa endereços de nomes. Essa separação já
está à vista sem rótulo algum, porque o campo do registro diz se o valor é um endereço ou um nome. O
adversário usado até aqui (`adversary.py`) a ignorava e, por isso, subestimava a religação dos
pseudônimos.

Correção, aplicada a todos os tratamentos, à curva de conhecimento parcial e ao observador
independente: o adversário também distingue endereços de nomes. Os números anteriores deixam de ser
usados. Os rótulos passam a ser comparados com o pseudônimo por fonte corrigido.

Sensibilidade acrescentada (`fields`): o adversário também sabe em quais campos cada identidade
aparece. É conhecimento externo adicional e fica fora do modelo principal; o resultado é relatado.

## Emenda 2 (2026-12-31, antes de medir a publicação com rótulos)

`both` passa a ser um nono tratamento, `labels`: o pseudônimo por fonte mais dois campos novos para
cada campo de identidade que guarda um endereço. Ele recebe todas as medidas dos demais (desafios,
consultas, famílias, exposição e vínculos). Nas perguntas de rede e de faixa interna, o analista
compara os campos novos. Expectativa: tudo o que o pseudônimo por fonte mantém, mais as 347 perguntas
de rede e de faixa interna; as 35 de convenção de nome continuam perdidas.
