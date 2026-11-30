# Contribuindo

Este repositório só aceita conteúdo **fictício ou genérico**.

Regras para qualquer exemplo, dado ou teste:

- Índices começam com `ex_` (por exemplo `ex_auth`, `ex_app`).
- Hosts seguem o padrão `host-01`, `host-02`.
- IPs ficam nas faixas reservadas para documentação (RFC 5737): `192.0.2.0/24`, `198.51.100.0/24` e `203.0.113.0/24`.
- Nada de nomes de empresas ou clientes, URLs internas, tokens, senhas ou exports de ambientes reais.

Antes de abrir um PR, rode `pytest`. Toda detecção nova precisa de `detection.spl`, de um `README.md` e de passar no `spl-lint` sem achados (o teste `tests/test_detections.py` confere isso).
