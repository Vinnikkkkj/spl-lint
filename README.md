# splunk-detection-toolkit

Duas coisas que se completam, para quem escreve detecções no Splunk:

1. **`spl-lint`**: um linter de SPL para buscas salvas e alertas. Acha problemas de performance, de agendamento e de lógica de alerta antes que virem incidente.
2. **Biblioteca de detecções**: exemplos de SPL com lógica explicada, técnica MITRE ATT&CK, falsos positivos e ajustes. Cada exemplo passa no próprio linter.

> **Tudo aqui é fictício.** Índices (`ex_auth`, `ex_app`), hosts (`host-01`), usuários (`u01`) e IPs (faixas reservadas RFC 5737) não existem em lugar nenhum. Veja o [CONTRIBUTING](CONTRIBUTING.md).

## spl-lint

Python puro, sem dependências. Precisa de Python 3.9 ou superior.

```bash
pip install -e .

spl-lint --spl "index=* | join host [ search index=b ]"
spl-lint --saved-searches saved_searches.json --macros macros.json --min-severity medium
```

O código de saída é `1` se houver algum achado de severidade alta, o que serve para CI.

`saved_searches.json` e `macros.json` são a saída da REST do Splunk:

```
/servicesNS/-/-/saved/searches?output_mode=json&count=0
/servicesNS/-/-/configs/conf-macros?output_mode=json&count=0
```

### Regras

| ID | Severidade | O que acha |
|---|---|---|
| C001 | alta | Cron acima de 12 execuções por hora ou com intervalo menor que 5 min |
| C002 | alta | Busca em tempo real |
| C003 | alta | Busca agendada sem `earliest` ou `latest` |
| C004 | alta | Uso de `tscollect` |
| C005 | alta | `index=*` |
| P001 | média | Busca sem `index` |
| P002 | média | Curinga no início de um termo |
| P003 | média | `join` |
| P004 | média | `transaction` |
| P005 | baixa | `append`, `appendcols` ou `map` |
| P006 | média | `sort` sem limite (corta em 10 000 linhas em silêncio) |
| P007 | alta | Janela "all time" |
| P009 | baixa | `rest` sem `splunk_server` |
| Q001 | média | Alerta sem ação e sem rastreamento |
| Q002 | alta | Janela menor que o intervalo do cron (buracos sem busca) |
| Q003 | alta | `stats count` sem `by` com condição "maior que 0" (dispara sempre) |
| Q004 | baixa | Alerta com ação e sem throttle |
| Q006 | baixa | Busca agendada sem descrição |
| Q007 | alta | Macro inexistente |
| Q008 | alta | Cron inválido |

O parser respeita aspas, crases e subsearches aninhados, expande macros com argumentos e interpreta cron de 5 campos. A nota final vai de 0 a 100, descontando por severidade.

As regras `C*` seguem os requisitos de `savedsearches.conf` para apps privados no Splunk Cloud, descritos na [página cloud-ready do Splunk](https://dev.splunk.com/enterprise/docs/planapps/cloudready/): no máximo 12 execuções por hora, intervalo mínimo de 5 minutos, sem busca em tempo real, `earliest` e `latest` obrigatórios, sem `tscollect` e sem `index=*`. Elas valem para buscas que você empacota em um app; uma busca criada direto pela interface não passa por esse crivo.

## Detecções

| # | Detecção | MITRE ATT&CK |
|---|---|---|
| [01](detections/01-login-falho-forca-bruta/) | Login falho em volume | T1110 Brute Force |
| [02](detections/02-pico-de-erros/) | Pico de erros 5xx por serviço | (observabilidade) |
| [03](detections/03-baseline-desvio-padrao/) | Baseline por desvio padrão | T1078, sinal de apoio |
| [04](detections/04-login-impossivel-viagem/) | Login com viagem impossível | T1078 Valid Accounts |

Cada pasta tem `detection.spl` (a busca) e `README.md` (objetivo, lógica linha a linha, agendamento, falsos positivos e ajustes).

## Dados de teste

`sample-data/` traz dois CSVs sintéticos com um cenário embutido para cada detecção. Para regenerar:

```bash
python tools/gen_sample_data.py
```

A semente é fixa, então a saída é sempre a mesma.

## Testes

```bash
pip install -e ".[dev]"
pytest
```

Os testes cobrem o parser, o cron, as macros, cada regra, a CLI e o gerador de dados. O `tests/test_detections.py` garante que toda detecção da biblioteca passa no `spl-lint` sem achados.

## Limitações

- As detecções foram escritas para o formato de campos dos CSVs de exemplo. Em um ambiente real, ajuste índice, sourcetype e nomes de campo (ou mapeie para o CIM).
- As quatro buscas foram executadas num Splunk Enterprise 10.2.1 contra os CSVs de exemplo e devolveram exatamente os cenários embutidos. O teste usou `makeresults` no lugar da primeira linha (índice e sourcetype), então a leitura real do índice e a extração de campos do seu ambiente não foram cobertas.

## Licença

[MIT](LICENSE)
