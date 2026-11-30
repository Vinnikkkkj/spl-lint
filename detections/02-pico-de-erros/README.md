# 02 · Pico de erros 5xx por serviço

**Técnica MITRE ATT&CK:** nenhuma. É um sinal de observabilidade (saúde do serviço). Se o pico vier de uma única origem, vale checar [T1499 Endpoint Denial of Service](https://attack.mitre.org/techniques/T1499/) como hipótese, mas isso é uma investigação posterior, não a lógica da detecção.

## Objetivo

Avisar quando um serviço passa a responder com muitos erros de servidor.

## Lógica

1. `index=ex_app sourcetype=ex:app:access` lê os logs de acesso.
2. `bin _time span=5m` agrupa em janelas de 5 minutos.
3. `stats count AS total count(eval(status>=500)) AS erros BY _time service` conta as requisições e os erros 5xx por serviço.
4. `eval taxa_erro=...` calcula a taxa de erro em porcentagem.
5. `where total>=50 AND taxa_erro>=5` exige volume mínimo (evita alarme com 1 erro em 2 requisições) e uma taxa acima de 5%.

## Agendamento sugerido

Cron `*/5 * * * *`, janela de `-10m` a `now`.

## Falsos positivos

- Deploy em andamento, com reinício de instâncias.
- Serviço de baixo tráfego perto do limite de volume mínimo.
- Dependência externa fora do ar, que não é falha do serviço em si.

## Ajustes

- Use `taxa_erro` por serviço crítico com limiares diferentes (um lookup de limiares por serviço resolve).
- Para um limiar que se adapta ao serviço, veja a detecção [03](../03-baseline-desvio-padrao/), que usa baseline.

## Dados de teste

`sample-data/app_access.csv`: o serviço `svc-b` chega a cerca de 50% de erros por 15 minutos.
