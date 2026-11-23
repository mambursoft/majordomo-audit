<?php
// Smoke-тест сканирования кода из БД (заглушки SQL-функций ядра).
function SQLTableExists($table) { return true; }
function SQLSelect($sql) {
    $scripts = array(
        array('ID' => 3, 'TITLE' => 'Bad script', 'CODE' => '$x = each($arr);' . "\n" . '$s = get_magic_quotes_gpc();'),
        array('ID' => 9, 'TITLE' => 'Good script', 'CODE' => 'foreach ($arr as $k => $v) { }'),
    );
    $methods = array(
        array('ID' => 7, 'OBJECT_ID' => 12, 'TITLE' => 'Old method', 'CODE' => '$res = mysql_query("SELECT 1");'),
    );
    return strpos($sql, 'scripts') !== false ? $scripts : $methods;
}
include dirname(__FILE__) . '/../src/lib/audit_db.php';

$result = audit_db_scan();
$checks = array();
$checks['sources'] = count(audit_db_sources()) === 3;
$checks['each_found'] = count($result['each']['ITEMS']) === 1;
$checks['magic_quotes_found'] = count($result['magic_quotes']['ITEMS']) === 1;
$checks['mysql_found'] = count($result['mysql_extension']['ITEMS']) === 1;
$checks['good_clean'] = true;
foreach ($result as $rule) {
    foreach ($rule['ITEMS'] as $item) {
        if ($item['ID'] === 9) $checks['good_clean'] = false;
    }
}
foreach ($checks as $name => $value) {
    echo $name . '=' . ($value ? 'OK' : 'FAIL') . "\n";
}
