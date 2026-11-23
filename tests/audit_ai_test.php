<?php
// Smoke-тест настроек AI и безопасного применения исправления.
$root = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'majordomo-audit-test' . DIRECTORY_SEPARATOR;
define('ROOT', $root);
if (!is_dir($root)) {
    mkdir($root, 0755, true);
}
if (!is_dir($root . 'modules')) {
    mkdir($root . 'modules', 0755, true);
}
include dirname(__FILE__) . '/../src/lib/audit_ai.php';

$results = array();
$results['providers'] = count(audit_ai_providers());

$config = audit_ai_config();
$config['enabled'] = 1;
$config['provider'] = 'deepseek';
$config['token'] = 'test-token';
$config = audit_ai_save_config($config);
$loaded = audit_ai_config();
$results['config_saved'] = $loaded['provider'] === 'deepseek' && $loaded['token'] === 'test-token';

$file = $root . 'modules/test.php';
file_put_contents($file, "<?php\n\$a = each(\$arr);\n");
$apply = audit_ai_apply($file, 2, 'foreach ($arr as $k => $v) { }');
$results['applied'] = strpos($apply, 'Исправлено') === 0;
$results['line_replaced'] = strpos(file_get_contents($file), 'foreach ($arr as $k => $v) { }') !== false;
$results['backup_created'] = count(glob($root . 'cms/audit/backups/test.php.*.bak')) > 0;

foreach ($results as $name => $value) {
    echo $name . '=' . (is_bool($value) ? ($value ? 'OK' : 'FAIL') : $value) . "\n";
}
