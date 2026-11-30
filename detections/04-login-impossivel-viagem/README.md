# 04 · Login com viagem impossível

**Técnica MITRE ATT&CK:** [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (táticas Initial Access, Persistence, Privilege Escalation e Defense Evasion). Credenciais válidas usadas por quem não é o dono da conta.

## Objetivo

Detectar o mesmo usuário autenticando em dois países diferentes num intervalo curto demais para uma viagem real.

## Lógica

1. Filtra os logins bem-sucedidos.
2. `sort 0 user _time` ordena por usuário e por tempo. O `0` evita o corte silencioso de 10 000 linhas do `sort`.
3. `streamstats current=f last(country) last(_time) BY user` traz, em cada login, o país e o horário do login anterior do mesmo usuário.
4. `eval minutos=...` mede o intervalo entre os dois logins.
5. `where` mantém o caso em que o país mudou e o intervalo foi menor que 60 minutos.

## Agendamento sugerido

Cron `*/15 * * * *`, janela de `-4h` a `now`. A janela maior garante que o login anterior esteja dentro do período.

## Falsos positivos

- VPN ou proxy que sai por outro país.
- Usuário com acesso móvel (rede celular) e acesso por Wi-Fi corporativo ao mesmo tempo.
- Base de geolocalização de IP imprecisa.

## Ajustes

- Aplique allowlist de IPs de VPN corporativa.
- Troque o limiar de 60 minutos por uma estimativa de velocidade (distância entre os países dividida pelo intervalo).
- Ignore contas de serviço, que podem rodar de vários lugares.

## Dados de teste

`sample-data/auth_events.csv`: o usuário `u05` faz login no Brasil e, poucos minutos depois, nos Estados Unidos.

A busca devolve **dois eventos** para esse cenário: a ida (BR para US, 3 minutos depois do login anterior) e a volta (US para BR, 42 minutos depois). Os dois são trocas de país em menos de 60 minutos. Em produção, deduplique por usuário numa janela (por exemplo com `stats earliest(_time) BY user`) para abrir um alerta só.
