# PHP Security Scanner

Auditoria estática defensiva de aplicações PHP: varre o projeto,
classifica cada ocorrência por severidade e gera relatório em JSON
+ registro de auditoria.

## Como usar

Requer PHP 8.0+.

```bash
php security_scanner.php /caminho/do/projeto
php security_scanner.php /caminho/do/projeto /pasta/do/relatorio
```

Ignora `vendor/`, `node_modules/` e `.git/`, não audita a si mesmo
e não segue links simbólicos para fora da pasta autorizada.

Saídas:
- `security_report.json` — achados detalhados (nível, arquivo,
  linha, problema, evidência)
- `security_audit.log` — uma linha JSON por auditoria realizada
- Código de saída: `0` = sem ocorrências, `1` = ocorrências,
  `2` = erro de uso

## Severidades

- **CRITICO** — `eval`, `unserialize`, execução de comandos do sistema
- **ALTO** — `exec`, consultas SQL sem parâmetros, inclusão dinâmica
  de arquivos, upload, entrada do usuário em SQL
- **MEDIO** — hash fraco (md5/sha1), entrada externa sem validação,
  `move_uploaded_file`, `extract`
- **BAIXO** — `display_errors` ligado, `phpinfo()`

## Teste do scanner

`testar_vulnerabilidades.php` verifica se o scanner realmente
encontra as vulnerabilidades que promete — e se não acusa código
seguro. São 14 verificações (detecções por severidade, relatório
JSON, códigos de saída e registro de auditoria):

```bash
php testar_vulnerabilidades.php   # ✅ Scanner aprovado
```

## Exemplos

```bash
php security_scanner.php exemplo-vulneravel   # 9 ocorrências (3 críticas)
php security_scanner.php exemplo-seguro       # só avisos MEDIO de entrada externa
```

É uma auditoria por padrões (linha a linha): rápida e boa para uma
primeira passada, mas não substitui revisão de código nem análise
de fluxo de dados.
