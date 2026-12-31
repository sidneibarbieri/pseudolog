# O ataque é o melhor possível, e os rótulos servem só ao teste? Protocolo fixado antes da execução (2026-12-31)

Análise posterior: foi pedida por uma revisão da versão 6, com os resultados dos protocolos 1 a 4 já
conhecidos. Nada abaixo foi calculado antes deste texto.

## 1. Adversário com contagens exatas

Dois substitutos são indistinguíveis quando nada do que se vê na publicação os separa. Num grupo de n
identidades indistinguíveis, nenhum palpite acerta mais de uma identidade em média, e nenhum cobre
mais ocorrências do que as da identidade mais frequente do grupo. Duas correções decorrem disso:

- nos tratamentos que juntam identidades de frequências diferentes (rede /24, por registro, remoção),
  o adversário passa a escolher a mais frequente do grupo; antes, escolhia ao acaso;
- no prefixo preservado, a assinatura passa a ser a forma completa da árvore de prefixos vista do
  endereço (subárvore irmã em cada nível, com suas contagens), e não só o conjunto de contagens sob
  cada prefixo.

Expectativa: sobem rede /24, por registro, remoção e, pouco, prefixo; pseudônimos e rótulos não mudam,
pois ali o grupo tem uma só frequência.

## 2. Adversário com contagens parciais, também para rótulos e prefixo

Contagens de 10%, 25%, 50% e 75% dos registros, e de uma metade contra a outra. O adversário escolhe o
alinhamento mais verossímil. Amostra de fração p: contagem conhecida k dada a publicada n segue a
binomial(n, p). Metades: k dado k + n segue a binomial(k + n, 1/2).

- só contagens: ordem de frequência, que maximiza a verossimilhança;
- rótulos: redes conhecidas, da maior para a menor, recebem o código livre mais verossímil do mesmo
  lado (interno ou externo); dentro da rede, ordem de frequência. É guloso, logo um limite inferior;
- prefixo: em cada bifurcação da árvore, a orientação de maior verossimilhança, calculada das folhas
  à raiz. O máximo é exato.

Empates ao acaso; 50 sorteios de amostra. Verificação: com p = 100% os três devem reproduzir o item 1,
a menos do sorteio.

## 3. Perguntas de rede em outros tamanhos

A mesma geração das 272 perguntas de rede, com prefixos de 16, 20 e 28 bits. Medidas: quantas cada
tratamento responde (rótulo de /24, prefixo, rede /24 legível, pseudônimo) e quanto religa um rótulo
do tamanho da própria pergunta. Expectativa: o rótulo de /24 falha nos três tamanhos e o prefixo
acerta todos; a afirmação do artigo sobre rótulos deve então limitar-se ao tamanho escolhido.

## 4. Desafios contra o mesmo número de consultas

Para cada defeito plantado no protocolo 3, a probabilidade de que consultas sorteadas em número igual
ao de desafios da fonte acusem o defeito, pela hipergeométrica, com os mesmos defeitos.

Tudo é relatado, qualquer que seja o resultado.
