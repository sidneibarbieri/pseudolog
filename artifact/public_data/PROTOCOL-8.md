# O que o escopo do pseudônimo devolve numa junção? Protocolo fixado antes da execução (2026-12-31)

Pedido por uma revisão externa da versão 7: o artigo mede o custo do pseudônimo único e não o benefício.
Os protocolos 1 a 7 já eram conhecidos. Destes dados foram lidos agora só nomes de campos, formato dos
valores e quantos eventos há de cada tipo no dia 1; nenhuma junção foi contada.

Dados: os dois dias da emulação APT29 (protocolo 6), todos os registros dos tipos usados. Sysmon 1 =
criação de processo, Sysmon 3 = conexão, Security 5156 = conexão permitida, Security 4624 = logon.

## Verdade conhecida, sem usar identidade

Sysmon 3 e Security 5156 descrevem a mesma conexão quando têm o mesmo número de processo, o mesmo par de
portas, o mesmo protocolo e horários a até 5 s. O `ProcessGuid` do Sysmon identifica o processo, e o seu
primeiro grupo identifica o computador. Uma conexão do Security cujos pares no Sysmon apontam para mais
de um computador fica fora, e a exclusão é contada. Um logon de rede (tipo 3) e uma conexão iniciada no
Sysmon são o mesmo acesso quando a porta de origem é igual e os horários distam até 5 s.

## Perguntas do analista

- J1, processo para conexão: dado um processo criado (Sysmon 1), quais conexões do Security saíram do
  mesmo computador até W depois? Chave: o computador. Certa: a verdade dá o mesmo computador.
- J2, logon para origem: dado um logon de rede de outro endereço (Security 4624; fora os de laço local),
  qual conexão do Sysmon o originou, de W antes até 5 s depois? Chave: o endereço de origem. Certa: a
  verdade liga o logon à conexão.

W = 60 s; sensibilidade com 10 e 300 s. Só entram inícios com ao menos uma junção certa possível em W, e
candidatos com verdade conhecida. Medidas: junções certas achadas sobre as existentes, e certas sobre as
apontadas.

## Escopos

Entrada; pseudônimo único; por fonte, exigindo códigos iguais; por fonte, com o analista que desiste da
chave e usa só a janela; e um escopo novo, **por campo**: o valor que ocorre no campo de computador recebe
o mesmo código em todas as fontes, e os demais, um código por fonte. A religação do escopo por campo usa o
ataque de contagens exatas, na amostra do protocolo 6 e em todos os registros.

## O escopo por fonte corta mesmo o vínculo?

Quem recebe o pseudônimo por fonte pode casar as conexões dos dois canais pela regra da verdade acima, que
só lê campos técnicos, e parear os códigos que aparecem juntos: computador com computador, origem com
origem, destino com destino. Cada código fica com o par mais votado, e vale o par em que a escolha é mútua.
Medida: pares certos sobre os pareados e sobre os valores comuns aos dois canais nesses registros; e a
religação quando o adversário usa os vínculos recuperados.

## Decisões

1. O artigo diz que o pseudônimo único devolve a junção se, nos dois dias e nas duas perguntas, a proporção
   de certas entre as apontadas superar a da janela sozinha em ao menos 20 pontos.
   Já garantido por prova: o pseudônimo único aponta as mesmas junções da entrada, e o por fonte, com
   códigos iguais, nenhuma. Pode falhar: o tamanho do ganho, que é o resultado.
2. Recomenda o escopo por campo se, nos dois dias, J1 ficar igual à do pseudônimo único e a religação em
   ocorrências superar a do por fonte em no máximo 5 pontos. Senão, relata o valor sem recomendar.
3. Diz que o escopo por fonte não basta para cortar vínculos se, nos dois dias, ao menos metade dos valores
   comuns for recuperada com 90% de acerto ou mais.

## Medidas descritivas, sem decisão

Exposição separada em três partes: piso (melhor palpite sem olhar o código), acréscimo por inferência e valor
legível; acerto da rede /24 de um endereço, além do acerto do endereço; efeitos pareados por fonte, com
cada fonte retirada por vez; teto de registros por tipo de evento em 100, 250, 500, 1.000, 2.000 e sem teto;
e os 40 desafios, com o resultado dos não resolvidos.

Tudo é relatado, qualquer que seja o resultado.

## Emenda 1 (2026-12-31, depois das junções e antes das medidas abaixo)

Já conhecidos: as decisões 2 e 3 foram atendidas; a 1 foi atendida em J1 e não em J2 (ganho de 7 pontos no dia
1 e de 1 no dia 2). Ao procurar por que o pseudônimo único ia de 84% para mais de 99% das ocorrências no
laboratório, vimos que quase toda a diferença é um empate: `NT AUTHORITY` e `SYSTEM` aparecem sempre nos mesmos
registros do Sysmon, um no campo de domínio e outro no de conta. O adversário de contagens não lê o campo.
Uma conta rápida, com o campo à vista, deu 99,7% nos dois dias já com o pseudônimo por fonte. A afirmação do
artigo de que o pseudônimo único eleva as ocorrências religadas depende, portanto, dessa omissão.

Medida nova, para todos os tratamentos, na instituição e nos dois dias: o adversário sabe em quantos registros
de cada fonte cada identidade aparece **em cada conjunto de campos**, e vê os campos de cada ocorrência. Unidade:
sorteia-se uma ocorrência (ou uma identidade e uma de suas ocorrências); o adversário vê o que o tratamento
publica e diz um nome. As duas versões do adversário ficam no artigo, lado a lado, inclusive no piso.

Decisão: a frase sobre o custo do pseudônimo único sai do artigo se, com os campos, a diferença em ocorrências for
de até 5 pontos nos dois dias; o que restar em identidades é relatado.

J2 perde 35 dos 100 logons do dia 1 porque os dois canais escrevem o mesmo IPv6 de dois modos. Acrescenta-se a
chave com a grafia normalizada antes da troca, relatada ao lado da original.

## Emenda 2 (2026-12-31, depois de uma conferência independente e antes de rodar de novo)

Outra sessão refez J1 com código próprio, chegou aos mesmos números e apontou três defeitos. Os valores
exploratórios dela já eram conhecidos ao escrever esta emenda; as decisões 1 a 3 não mudam.

1. Registros iguais do mesmo instante eram contados uma vez, sem aviso, porque `Event` era chave de dicionário.
   Passa a valer cada registro: nada é juntado, nos certos, nos apontados e nos existentes.
2. As duas pontas de uma conexão entre dois computadores podiam casar entre si quando o processo é o System
   (número 4 em todo Windows). O par passa a exigir a mesma direção: conexão iniciada no Sysmon com saída no
   Security, recebida com entrada. Diagnóstico relatado, fora da verdade: em quantas conexões o computador
   verdadeiro difere do nome escrito no registro do Security.
3. J1 pergunta pelas conexões do **computador** em volta do processo. Para as conexões do **próprio processo**, o
   número do processo, que nenhum tratamento troca, pode bastar. Pergunta nova, J3: dado um processo criado,
   quais conexões do Security são dele até W depois? Certa: o mesmo `ProcessGuid`. Chaves: código do
   computador, número do processo, e os dois. J3 é sempre relatada ao lado de J1.

Consequência para o texto: "o pseudônimo por fonte perde todas as junções" só pode ser dito das junções feitas
pelo código. Se o número do processo sozinho acertar ao menos 90% em J3 nos dois dias, o artigo diz que essa
pergunta não precisa de código comum.
