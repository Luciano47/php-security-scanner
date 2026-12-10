<?php
/**
 * testar_vulnerabilidades.php
 * Programa de teste: verifica se o security_scanner.php realmente
 * encontra as vulnerabilidades que promete — e se não acusa código seguro.
 *
 * Uso: php testar_vulnerabilidades.php
 * Código de saída: 0 = todos os testes passaram, 1 = algum falhou.
 */

declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    fwrite(STDERR, "Este programa deve ser executado na linha de comando.\n");
    exit(2);
}

$base = __DIR__;
$scanner = $base . '/security_scanner.php';
$pastaSaida = sys_get_temp_dir() . '/teste-scanner-' . getmypid();
mkdir($pastaSaida, 0777, true);

$passou = 0;
$falhou = 0;

function verificar(string $nome, bool $condicao, string $detalhe = ''): void
{
    global $passou, $falhou;
    if ($condicao) {
        $passou++;
        echo "  ✅ {$nome}\n";
    } else {
        $falhou++;
        echo "  ❌ {$nome}" . ($detalhe !== '' ? " — {$detalhe}" : '') . "\n";
    }
}

/** Roda o scanner numa pasta e devolve [código de saída, relatório decodificado]. */
function rodarScanner(string $scanner, string $alvo, string $saida): array
{
    $comando = sprintf(
        '%s %s %s %s 2>/dev/null',
        escapeshellarg(PHP_BINARY),
        escapeshellarg($scanner),
        escapeshellarg($alvo),
        escapeshellarg($saida)
    );
    exec($comando, $linhas, $codigo);
    $relatorio = json_decode(
        (string) @file_get_contents($saida . '/security_report.json'),
        true
    );
    return [$codigo, is_array($relatorio) ? $relatorio : []];
}

echo "=== Teste do PHP Security Scanner ===\n\n";

echo "1) Programa vulnerável (exemplo-vulneravel)\n";
[$codigo, $rel] = rodarScanner($scanner, $base . '/exemplo-vulneravel', $pastaSaida);
$achados = $rel['resultados'] ?? [];
$problemas = array_column($achados, 'problema');
$niveis = array_count_values(array_column($achados, 'nivel'));

verificar('Código de saída 1 (ocorrências encontradas)', $codigo === 1, "veio {$codigo}");
verificar('Relatório JSON válido e completo',
    ($rel['arquivos_analisados'] ?? 0) === 1
    && ($rel['vulnerabilidades_suspeitas'] ?? 0) === count($achados));
verificar('Detectou eval (CRITICO)',
    in_array('Execução dinâmica de código', $problemas, true));
verificar('Detectou unserialize (CRITICO)',
    in_array('Desserialização potencialmente insegura', $problemas, true));
verificar('Detectou shell_exec (CRITICO)',
    in_array('Execução de comandos do sistema', $problemas, true));
verificar('Detectou include dinâmico (ALTO)',
    in_array('Inclusão dinâmica de arquivos', $problemas, true));
verificar('Detectou md5 (MEDIO)',
    in_array('Hash inadequado para armazenamento de senhas', $problemas, true));
verificar('Detectou phpinfo (BAIXO)',
    in_array('Exposição potencial de informações do servidor', $problemas, true));
verificar('Pelo menos 3 ocorrências CRITICO', ($niveis['CRITICO'] ?? 0) >= 3,
    'veio ' . ($niveis['CRITICO'] ?? 0));

echo "\n2) Programa seguro (exemplo-seguro)\n";
[$codigo, $rel] = rodarScanner($scanner, $base . '/exemplo-seguro', $pastaSaida);
$niveis = array_count_values(array_column($rel['resultados'] ?? [], 'nivel'));
verificar('Nenhuma ocorrência CRITICO', empty($niveis['CRITICO']));
verificar('Nenhuma ocorrência ALTO', empty($niveis['ALTO']));
verificar('Só avisos MEDIO de entrada externa (esperado)',
    ($rel['vulnerabilidades_suspeitas'] ?? 0) === ($niveis['MEDIO'] ?? 0));

echo "\n3) Erros de uso\n";
exec(sprintf('%s %s /pasta/que/nao/existe 2>/dev/null',
    escapeshellarg(PHP_BINARY), escapeshellarg($scanner)), $linhas, $codigo);
verificar('Pasta inexistente sai com código 2', $codigo === 2, "veio {$codigo}");

echo "\n4) Registro de auditoria\n";
$log = (string) @file_get_contents($pastaSaida . '/security_audit.log');
verificar('security_audit.log registrou as auditorias',
    substr_count($log, 'AUDITORIA_FINALIZADA') >= 2);

// Limpeza dos arquivos temporários do teste
@unlink($pastaSaida . '/security_report.json');
@unlink($pastaSaida . '/security_audit.log');
@rmdir($pastaSaida);

echo "\n====================================\n";
echo "Testes: {$passou} passaram, {$falhou} falharam\n";
echo $falhou === 0 ? "✅ Scanner aprovado\n" : "❌ Scanner reprovado\n";
exit($falhou === 0 ? 0 : 1);
