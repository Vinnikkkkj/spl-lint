# Contribuindo

Este repositório só aceita conteúdo **fictício ou genérico**.

Em qualquer teste, exemplo ou documentação:

- Use índices fictícios, como `ex_app`, `web` ou `a`, e hosts como `host-01`.
- Use IPs das faixas reservadas para documentação (RFC 5737): `192.0.2.0/24`, `198.51.100.0/24` e `203.0.113.0/24`.
- Nada de nomes de empresas ou clientes, URLs internas, tokens, senhas ou exports de ambientes reais.

## Regra nova

Toda regra nova precisa de:

1. Um ID na família certa: `C` (Splunk Cloud), `P` (performance) ou `Q` (qualidade do alerta).
2. Um teste em `tests/test_rules.py` que mostre quando ela dispara e quando **não** dispara.
3. Uma linha na tabela de regras do `README.md`.

Antes de abrir um PR, rode `pytest`.
