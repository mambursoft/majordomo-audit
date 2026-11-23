<?php
/**
 * Проверка пользовательского кода из БД (scripts, methods).
 * Дополняет file-based аудит из audit.php.
 */

function audit_db_sources()
{
    $sources = array();
    $queries = array(
        'scripts' => 'SELECT ID, TITLE, CODE FROM scripts',
        'methods' => 'SELECT ID, OBJECT_ID, TITLE, CODE FROM methods',
    );
    foreach ($queries as $table => $sql) {
        if (!function_exists('SQLTableExists') || !SQLTableExists($table)) {
            continue;
        }
        $rows = @SQLSelect($sql);
        if (!is_array($rows)) {
            continue;
        }
        foreach ($rows as $row) {
            $label = isset($row['TITLE']) ? (string)$row['TITLE'] : '';
            if ($table === 'methods' && !empty($row['OBJECT_ID'])) {
                $label = 'method #' . (int)$row['OBJECT_ID'] . ' / ' . $label;
            }
            $sources[] = array(
                'TABLE' => $table,
                'ID' => (int)$row['ID'],
                'LABEL' => $label,
                'CODE' => isset($row['CODE']) ? (string)$row['CODE'] : '',
            );
        }
    }
    return $sources;
}

function audit_db_rules()
{
    return array(
        'create_function' => array(
            'severity' => 'error',
            'pattern' => '/\bcreate_function\s*\(/i',
            'recommendation' => 'PHP 8: create_function() удалён. Используйте анонимную функцию.',
        ),
        'each' => array(
            'severity' => 'error',
            'pattern' => '/\beach\s*\(/i',
            'recommendation' => 'PHP 8: each() удалён. Используйте foreach().',
        ),
        'mysql_extension' => array(
            'severity' => 'error',
            'pattern' => '/\bmysql_(connect|query|fetch_|escape_string|real_escape_string)/i',
            'recommendation' => 'PHP 7+: ext/mysql удалён. Используйте ядровой объект $db.',
        ),
        'ereg_split' => array(
            'severity' => 'error',
            'pattern' => '/\b(ereg|ereg_replace|eregi|split|spliti)\s*\(/i',
            'recommendation' => 'PHP 7+: POSIX regex удалены. Используйте preg_match()/preg_split().',
        ),
        'magic_quotes' => array(
            'severity' => 'error',
            'pattern' => '/\bget_magic_quotes_(gpc|runtime)\s*\(/i',
            'recommendation' => 'PHP 8: функции magic quotes удалены.',
        ),
        'curly_offset' => array(
            'severity' => 'warning',
            'pattern' => '/\$[A-Za-z_][A-Za-z0-9_]*\{[^\}]{1,30}\}/',
            'recommendation' => 'PHP 8: фигурные скобки в смещениях устарели. Используйте квадратные.',
        ),
        'jquery_live' => array(
            'severity' => 'warning',
            'pattern' => '/\.live\s*\(/',
            'recommendation' => 'jQuery 1.9+: .live() удалён. Используйте делегированный .on().',
        ),
        'jquery_size' => array(
            'severity' => 'warning',
            'pattern' => '/\.size\s*\(\s*\)/',
            'recommendation' => 'jQuery 3+: .size() удалён. Используйте .length.',
        ),
        'old_jquery' => array(
            'severity' => 'info',
            'pattern' => '/jquery-3\.3\.1/',
            'recommendation' => 'Обновить ссылку на jquery-3.7.1.min.js.',
        ),
    );
}

function audit_db_scan($limitPerRule = 30)
{
    $rules = audit_db_rules();
    $result = array();
    foreach ($rules as $id => $rule) {
        $result[$id] = array('INFO' => $rule, 'ITEMS' => array());
    }
    foreach (audit_db_sources() as $source) {
        $lines = explode("\n", str_replace("\r", "", $source['CODE']));
        foreach ($lines as $index => $line) {
            foreach ($rules as $id => $rule) {
                if (count($result[$id]['ITEMS']) >= $limitPerRule) {
                    continue;
                }
                if (preg_match($rule['pattern'], $line)) {
                    $result[$id]['ITEMS'][] = array(
                        'TABLE' => $source['TABLE'],
                        'ID' => $source['ID'],
                        'LABEL' => $source['LABEL'],
                        'LINE' => $index + 1,
                        'SNIPPET' => trim(substr($line, 0, 160)),
                    );
                }
            }
        }
    }
    return $result;
}

function audit_db_fix_command($ruleId, $item)
{
    $table = $item['TABLE'] === 'methods' ? 'methods' : 'scripts';
    return "SELECT ID, TITLE FROM $table WHERE ID=" . (int)$item['ID'] . " -- " . $item['LABEL'];
}
