# Leitura por modelo local: protocolo fixado antes da primeira execução (2026-12-30)

**Pergunta.** Trocar identidades por marcadores antes da consulta a um modelo, e restaurar a
resposta localmente, muda o acerto? A forma do marcador importa?

**Itens.** 7 fontes (Arquivos fica fora: nenhum campo de identidade tem 3 valores) x 4 perguntas x
4 trechos = até 112 itens. Cada trecho tem 15 registros sorteados com semente fixa. As perguntas
repetem as operações dos desafios: valor mais frequente, número de valores distintos, quantos
registros repetem a identidade de um registro dado, e valor no último registro de um evento.
A resposta correta é calculada por consulta no próprio trecho, sem anotação.

**Condições (mesmo item, mesmos registros).** original; marcador tipado (`$IP_1`), estável no
trecho; código opaco (`id_` + 16 hexadecimais), estável no trecho; marcador por registro
(controle negativo, espera-se queda onde a pergunta conta repetição).

**Modelos.** Somente locais, por Ollama em 127.0.0.1: mistral-small3.2 e qwen3.6; temperatura 0,
sem raciocínio estendido. Nenhum registro sai da máquina.

**Medidas.** Acerto exato depois da restauração. Diferença pareada para a condição original, com
intervalo de 95% por reamostragem de itens dentro de fonte, e teste exato dos pares discordantes.
Resposta inexistente no trecho (erro de cópia). Identidades originais legíveis no texto enviado,
conferidas contra as identidades de todo o conjunto.

**Leitura.** Diferença cujo intervalo exclui zero é efeito. Se inclui zero, relata-se o intervalo,
sem chamar de equivalência. Todos os itens e as duas execuções são relatados.

**Emenda anterior à rodada (2026-12-30).** Duas chamadas de ensaio mostraram o modelo recusando
marcadores por serem "placeholders". A mesma frase de aviso passou a abrir o texto nas quatro
condições. As duas respostas do ensaio não entram nos resultados.

**Emenda durante a rodada, sem consulta às respostas (2026-12-30).** Abstenções (resposta vazia,
"não é possível", "placeholder" e equivalentes) passam a ser contadas em separado das respostas
inventadas. Itens, condições, modelos e a medida principal não mudam. Todas as quatro perguntas leem
campos de identidade, de modo que não há perguntas técnicas a separar.

**Correções depois da rodada (2026-12-31).** Uma revisão do código notou que `ask.py` seguiria um
proxy configurado na máquina. Não havia proxy, nem no ambiente nem no sistema, e o cliente agora o
ignora sempre. O arquivo de respostas passa a levar a versão do modelo no nome. A contagem de
identidades legíveis inclui nomes curtos. Itens, textos enviados e respostas são os mesmos.
