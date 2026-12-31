# Os resultados se repetem em dados públicos? Protocolo fixado antes da execução (2026-12-31)

Dados: emulação APT29 do OTRF Security-Datasets, dois dias, coletados em laboratório de computadores
Windows. É um ambiente de teste, e não produção. Antes deste texto foram lidos somente os nomes dos
canais e dos campos, com quantos registros têm cada um; nenhum valor de identidade foi lido.

Cada dia é uma repetição separada. Fonte = canal de eventos com ao menos 1.000 registros no dia:
Sysmon, Security, PowerShell/Operational e Windows PowerShell ("security" e "Security" são o mesmo
canal). O computador que gerou o registro (`Hostname`) está em todos os registros por construção.

Campos: SourceIp/SourceAddress/IpAddress = origem; DestinationIp/DestAddress = destino;
SubjectUserName ou AccountName = usuário; TargetUserName ou User = conta; Hostname = máquina;
SubjectDomainName ou Domain = domínio; WorkstationName = máquina de origem. "::ffff:" antes de um
IPv4 é retirado. Campos técnicos: EventID, Category, Image, ParentImage, CommandLine, TargetObject,
ShareName, LogonType, DestinationPort, ProcessName, ObjectType, ObjectName, ScriptBlockText. O campo
Message repete os outros em prosa e fica fora.

## 1. Entre fontes, com todos os registros

Por par de fontes: identidades em comum, exatas e pelo critério tolerante, e intervalo de captura;
separadas em computador que gerou o registro, endereços e demais nomes. Expectativa: a coleta foi
organizada por computadores e por janela, logo os pares devem compartilhar identidades no mesmo
período, ao contrário das oito fontes da instituição.

Decisão: "a coleta limita a correlação" ganha apoio se ao menos metade dos pares tiver, no mesmo
período, alguma identidade em comum além do computador que gerou o registro. Caso contrário, a frase
fica restrita à instituição. O dado não identifica a causa na instituição, em nenhum dos casos.

## 2. Perguntas e religação

Até 500 registros por fonte e código de evento, os de menor hash SHA-256 da linha, para que tipos
raros apareçam. Mesmo código das perguntas de comparação, conteúdo, relação e outro lugar, dos
tratamentos e do ataque com contagens exatas. As frequências são as da amostra.

Já garantido por prova ou por construção: pseudônimo por fonte e único mantêm as comparações; o
rótulo e o prefixo nunca religam menos que o pseudônimo. Pode falhar: quanto se perde na rede /24, se
rótulos ficam abaixo do prefixo e o tamanho das diferenças. Decisão: o artigo só diz que o custo da
estrutura se repete se, nos dois dias, o prefixo superar o pseudônimo em ao menos 5 pontos de
ocorrências; diz que rótulos custam menos que o prefixo só se isso valer nos dois dias. Senão, relata
os valores e limita a afirmação à instituição.

Tudo é relatado, qualquer que seja o resultado.
