# 03 · Baseline por desvio padrão (volume de logins por usuário)

**Técnica MITRE ATT&CK:** não há uma técnica única. É um sinal de apoio que pode indicar uso indevido de conta ([T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)) ou automação de login. Serve de modelo para qualquer métrica com comportamento "normal" por entidade.

## Objetivo

Achar usuários cujo volume de logins por hora foge do próprio padrão, sem precisar de um limiar fixo.

## Lógica

1. Filtra os logins bem-sucedidos.
2. `bin _time span=1h` e `stats count BY _time user` contam os logins por usuário e por hora.
3. `eventstats avg() stdev() BY user` calcula a média e o desvio padrão de cada usuário sobre todo o período da busca, sem colapsar as linhas.
4. `where desvio>0 AND logins>media+3*desvio` mantém as horas acima de 3 desvios da média. A condição `desvio>0` evita falso alarme em quem tem volume constante.

## Agendamento sugerido

Cron `0 * * * *` (a cada hora), janela de `-7d@h` a `@h`. A janela longa é o que forma o baseline.

## Limitações

- O baseline inclui a própria hora avaliada. Com poucos dias de histórico o pico "puxa" a média. Para um baseline limpo, calcule média e desvio numa janela anterior (por exemplo com `append` ou lookup gerado por outra busca agendada).
- Usuário novo, com pouco histórico, gera resultado instável.
- Fim de semana e horário comercial têm padrões diferentes. Se isso importar, adicione `date_wday` à chave do `BY`.

## Falsos positivos

- Início de turno ou campanha interna que concentra logins.
- Mudança de política de sessão (sessões mais curtas geram mais logins).

## Dados de teste

`sample-data/auth_events.csv`: o usuário `u03` faz 30 logins na mesma hora, bem acima do próprio padrão.
