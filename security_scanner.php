<?php
/**
 * PHP SECURITY SCANNER
 * Auditoria estática defensiva de aplicações PHP.
 * Uso: php security_scanner.php /caminho/do/projeto [pasta_do_relatorio]
 *
 * Gera security_report.json (achados detalhados) e acrescenta uma linha
 * em security_audit.log a cada auditoria.
 * Código de saída: 0 = sem ocorrências, 1 = ocorrências encontradas,
 * 2 = erro de uso — dá pra usar em automação e alertas.
 * Requer PHP 8.0+.
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Este programa deve ser executado na linha de comando.\n");
    exit(2);
}

date_default_timezone_set('America/Sao_Paulo');

$target = $argv[1] ?? null;

if (!$target || !is_dir($target)) {
    fwrite(STDERR, "Uso: php security_scanner.php /caminho/do/projeto [pasta_do_relatorio]\n");
    exit(2);
}

$target = realpath($target);
$pastaRelatorio = $argv[2] ?? __DIR__;
if (!is_dir($pastaRelatorio) || !is_writable($pastaRelatorio)) {
    fwrite(STDERR, "Erro: pasta do relatório não existe ou não é gravável: {$pastaRelatorio}\n");
    exit(2);
}
$report = $pastaRelatorio . '/security_report.json';
$audit  = $pastaRelatorio . '/security_audit.log';

// Pastas que não são código do projeto (dependências e controle de versão)
$pastasIgnoradas = ['vendor', 'node_modules', '.git'];

// Não casa método (->exec(), ::exec()) nem definição de função
$naoMetodo = '(?<!->)(?<!::)(?<!function\s)';

$rules = [
    'CRITICO' => [
        '/' . $naoMetodo . '\beval\s*\(/i' =>
            'Execução dinâmica de código',
        '/' . $naoMetodo . '\bunserialize\s*\(/i' =>
            'Desserialização potencialmente insegura',
        '/' . $naoMetodo . '\b(shell_exec|system|passthru|proc_open|popen)\s*\(/i' =>
            'Execução de comandos do sistema',
    ],
    'ALTO' => [
        '/' . $naoMetodo . '\bexec\s*\(/i' =>
            'Execução de comandos externos',
        '/\b(mysql_query|mysqli_query)\s*\(/i' =>
            'Verificar consultas SQL e uso de parâmetros',
        // com ou sem parênteses: include $pagina; também é inclusão dinâmica
        '/\b(include|require)(_once)?\s*\(?\s*\$/i' =>
            'Inclusão dinâmica de arquivos',
        '/\$_FILES\s*\[/i' =>
            'Upload de arquivos: verificar validação e armazenamento',
        '/(\$_(GET|POST|REQUEST)\s*\[.*\].*(SELECT|INSERT|UPDATE|DELETE)|(SELECT|INSERT|UPDATE|DELETE).*\$_(GET|POST|REQUEST)\s*\[)/i' =>
            'Possível entrada do usuário em SQL',
    ],
    'MEDIO' => [
        '/\b(md5|sha1)\s*\(/i' =>
            'Hash inadequado para armazenamento de senhas',
        '/\$_(GET|POST|REQUEST|COOKIE)\s*\[/' =>
            'Entrada externa: verificar validação',
        '/\bmove_uploaded_file\s*\(/i' =>
            'Verificar segurança do upload',
        '/' . $naoMetodo . '\bextract\s*\(/i' =>
            'Verificar criação insegura de variáveis',
    ],
    'BAIXO' => [
        '/display_errors\s*=\s*On/i' =>
            'Exibição de erros em ambiente de produção',
        '/' . $naoMetodo . '\bphpinfo\s*\(/i' =>
            'Exposição potencial de informações do servidor',
    ],
];

$findings = [];
$filesScanned = 0;
$prefixo = rtrim($target, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

$iterator = new RecursiveIteratorIterator(
    new RecursiveCallbackFilterIterator(
        new RecursiveDirectoryIterator($target, FilesystemIterator::SKIP_DOTS),
        function (SplFileInfo $atual) use ($pastasIgnoradas): bool {
            if ($atual->isDir()) {
                return !in_array($atual->getFilename(), $pastasIgnoradas, true);
            }
            return true;
        }
    )
);

foreach ($iterator as $file) {
    if (!$file->isFile() || strtolower($file->getExtension()) !== 'php') {
        continue;
    }

    $path = $file->getRealPath();

    // Evita links simbólicos que escapem da pasta autorizada.
    if (!$path || !str_starts_with($path, $prefixo)) {
        continue;
    }

    // Não audita a si mesmo: as próprias regras casariam com o código.
    if ($path === realpath(__FILE__)) {
        continue;
    }

    $content = @file_get_contents($path);
    if ($content === false) {
        continue;
    }

    $filesScanned++;
    $lines = explode("\n", $content);

    foreach ($lines as $index => $line) {
        foreach ($rules as $severity => $checks) {
            foreach ($checks as $pattern => $description) {
                if (preg_match($pattern, $line)) {
                    $findings[] = [
                        'nivel' => $severity,
                        'arquivo' => substr($path, strlen($prefixo)),
                        'linha' => $index + 1,
                        'problema' => $description,
                        'evidencia' => trim(substr($line, 0, 250)),
                        'data' => date('c'),
                    ];
                }
            }
        }
    }
}

$result = [
    'projeto' => basename($target),
    'data_auditoria' => date('c'),
    'arquivos_analisados' => $filesScanned,
    'vulnerabilidades_suspeitas' => count($findings),
    'resultados' => $findings,
];

$json = json_encode(
    $result,
    JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
);
if ($json === false || file_put_contents($report, $json) === false) {
    fwrite(STDERR, "Erro: não consegui gravar o relatório em {$report}\n");
    exit(2);
}

$log = [
    'data' => date('c'),
    'evento' => 'AUDITORIA_FINALIZADA',
    'projeto' => basename($target),
    'arquivos' => $filesScanned,
    'ocorrencias' => count($findings),
];

file_put_contents(
    $audit,
    json_encode($log, JSON_UNESCAPED_UNICODE) . PHP_EOL,
    FILE_APPEND | LOCK_EX
);

$porNivel = array_count_values(array_column($findings, 'nivel'));

echo "\n====================================\n";
echo "       PHP SECURITY SCANNER\n";
echo "====================================\n";
echo "Arquivos analisados: $filesScanned\n";
echo 'Ocorrências: ' . count($findings);
if ($findings) {
    $resumo = [];
    foreach (['CRITICO', 'ALTO', 'MEDIO', 'BAIXO'] as $nivel) {
        if (!empty($porNivel[$nivel])) {
            $resumo[] = "{$nivel}: {$porNivel[$nivel]}";
        }
    }
    echo ' (' . implode(', ', $resumo) . ')';
}
echo "\nRelatório: $report\n";
echo "Registro: $audit\n";
echo "====================================\n";

foreach ($findings as $finding) {
    echo "[{$finding['nivel']}] ";
    echo "{$finding['arquivo']}:{$finding['linha']} ";
    echo "- {$finding['problema']}\n";
}

exit($findings ? 1 : 0);
