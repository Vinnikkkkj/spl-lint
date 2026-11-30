# splunk-detection-toolkit

**`spl-lint`**: um linter de SPL para buscas salvas e alertas do Splunk. Ele acha problemas de performance, de agendamento e de lógica de alerta antes que virem incidente.

- Python puro, sem dependências. Precisa de Python 3.9 ou superior.
- Lê uma busca avulsa ou o JSON da REST do Splunk com todas as suas buscas salvas.
- Devolve achados por severidade, com a explicação e a correção sugerida, mais uma nota de 0 a 100.
- Retorna código de saída `1` quando há achado de severidade alta, o que serve para CI.

## Uso

```bash
pip install -e .

spl-lint --spl "index=* | tscollect namespace=x" --min-severity high
```

```
spl  nota 50/100
  [high] C004 Uso de tscollect: A SPL chama tscollect.
        correção: Remover; o Cloud rejeita tscollect em busca agendada.
  [high] C005 index=* na busca: A SPL usa index=*.
        correção: Listar os índices necessários (index=a OR index=b).
```

Para auditar todas as buscas de um ambiente, exporte o JSON da REST e passe os arquivos:

```bash
spl-lint --saved-searches saved_searches.json --macros macros.json --min-severity medium
```

Os dois arquivos são a saída destes endpoints:

```
/servicesNS/-/-/saved/searches?output_mode=json&count=0
/servicesNS/-/-/configs/conf-macros?output_mode=json&count=0
```

Com `--macros`, o linter expande as macros antes de analisar, então uma macro que esconde um `index=*` é pega. Sem esse arquivo, macros desconhecidas viram o achado Q007.

Também funciona como módulo: `python -m spl_lint --spl "..."`.

## Regras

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

A nota começa em 100 e perde 25 pontos por achado de severidade alta, 10 por média e 3 por baixa.

As regras `C*` seguem os requisitos de `savedsearches.conf` para apps privados no Splunk Cloud, descritos na [página cloud-ready do Splunk](https://dev.splunk.com/enterprise/docs/planapps/cloudready/): no máximo 12 execuções por hora, intervalo mínimo de 5 minutos, sem busca em tempo real, `earliest` e `latest` obrigatórios, sem `tscollect` e sem `index=*`. Elas valem para buscas que você empacota em um app; uma busca criada direto pela interface não passa por esse crivo.

## Como funciona

- O parser divide o pipeline respeitando aspas, crases e subsearches aninhados, e analisa cada subsearch também.
- As macros são expandidas com argumentos e com profundidade limitada, para não entrar em laço.
- O cron de 5 campos é interpretado (listas, intervalos, passos e nomes de dia e mês) para calcular execuções por hora e o menor intervalo entre execuções.
- A janela de tempo relativa (`-24h@h`, `-1d@d`, `rt-5m`) vira segundos para comparar com o cron.
- A REST do Splunk devolve booleanos JSON em vez de texto, e o linter aceita os dois.

## Testes

```bash
pip install -e ".[dev]"
pytest
```

Os testes cobrem o parser, o cron, as macros, a janela de tempo, cada regra, a nota e a CLI.

## Limitações

- O linter analisa o texto da SPL e a configuração da busca. Ele não executa a busca nem consulta índices, então não sabe se um índice existe nem quanto dado ele devolve.
- As regras são heurísticas: um achado indica um ponto a revisar, e nem todo `join` é um problema.
- Cron de 5 campos apenas. Expressões fora desse formato viram o achado Q008.
- Os testes automatizados rodam em Python 3.12 no GitHub Actions. O linter não foi testado contra um export de um ambiente grande e real.

## Licença

[MIT](LICENSE)
