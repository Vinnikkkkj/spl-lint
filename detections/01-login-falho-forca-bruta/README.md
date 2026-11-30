# 01 · Login falho em volume (força bruta)

**Técnica MITRE ATT&CK:** [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) (tática Credential Access). A variante com muitos usuários por origem é a T1110.003, Password Spraying.

## Objetivo

Encontrar origens que acumulam muitas falhas de autenticação em poucos minutos.

## Lógica

1. `index=ex_auth sourcetype=ex:auth action=failure` filtra só as falhas, já pelo índice e pelo sourcetype.
2. `bin _time span=5m` agrupa o tempo em janelas de 5 minutos.
3. `stats ... BY _time src_ip` conta as falhas por origem e por janela, e também quantos usuários diferentes cada origem tentou.
4. `where falhas>=10` mantém só as origens acima do limiar.

## Como interpretar

| `usuarios_distintos` | Leitura provável |
|---|---|
| 1 | Força bruta contra uma conta |
| 5 ou mais | Password spraying (poucas senhas contra muitas contas) |

## Agendamento sugerido

Cron `*/5 * * * *`, janela de `-10m` a `now`. A janela é maior que o intervalo do cron de propósito, para não perder eventos na fronteira (a regra Q002 do `spl-lint` cobra isso).

## Falsos positivos

- Conta de serviço com senha expirada, que tenta de novo em loop.
- Origem atrás de NAT compartilhado (um escritório inteiro com a mesma saída).
- Scanner de vulnerabilidade autorizado.

## Ajustes

- Suba o limiar (`>=10`) em ambientes com muito ruído.
- Exclua origens conhecidas com um lookup de allowlist.
- Para correlacionar com sucesso depois das falhas (possível comprometimento), junte com `action=success` na mesma origem.

## Dados de teste

`sample-data/auth_events.csv`: a origem `198.51.100.7` faz 40 falhas contra a conta `admin` em poucos minutos.
