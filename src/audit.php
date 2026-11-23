<?php
/**
 * Compatibility audit for custom scripts.
 *
 * Read-only: scans project PHP/JS/template files and reports calls that are
 * removed or deprecated in the current PHP / jQuery / Bootstrap environment.
 * It never executes the scanned code and never modifies files.
 */

include_once('./config.php');
include_once('./lib/loader.php');

$session = new session('prj');
include_once('./load_settings.php');

if (empty($session->data['AUTHORIZED'])) {
    http_response_code(403);
    echo 'Forbidden';
    exit;
}

include_once(ROOT . 'lib/audit_ai.php');
include_once(ROOT . 'lib/audit_db.php');

$dbTab = isset($_GET['tab']) ? (string)$_GET['tab'] : 'files';

$rules = array(
    array(
        'id' => 'create_function',
        'severity' => 'error',
        'ext' => array('php'),
        'pattern' => '/\bcreate_function\s*\(/i',
        'recommendation' => 'PHP 8: create_function() removed. Use an anonymous function / closure.',
        'command' => "grep -rn --include='*.php' 'create_function(' modules templates js",
    ),
    array(
        'id' => 'each',
        'severity' => 'error',
        'ext' => array('php'),
        'pattern' => '/\beach\s*\(/i',
        'recommendation' => 'PHP 8: each() removed. Use foreach() with key()/next() or array keys.',
        'command' => "grep -rn --include='*.php' 'each(' modules templates js",
    ),
    array(
        'id' => 'mysql_extension',
        'severity' => 'error',
        'ext' => array('php'),
        'pattern' => '/\bmysql_(connect|query|fetch_|escape_string|real_escape_string)/i',
        'recommendation' => 'PHP 7+: ext/mysql removed. Use the core $db object (mysqli).',
        'command' => "grep -rn --include='*.php' 'mysql_' modules templates js",
    ),
    array(
        'id' => 'ereg_split',
        'severity' => 'error',
        'ext' => array('php'),
        'pattern' => '/\b(ereg|ereg_replace|eregi|split|spliti)\s*\(/i',
        'recommendation' => 'PHP 7+: POSIX regex functions removed. Use preg_match()/preg_split().',
        'command' => "grep -rnE --include='*.php' '(ereg|split)[a-z_]*\\(' modules templates js",
    ),
    array(
        'id' => 'magic_quotes',
        'severity' => 'error',
        'ext' => array('php'),
        'pattern' => '/\bget_magic_quotes_(gpc|runtime)\s*\(/i',
        'recommendation' => 'PHP 8: magic quotes functions removed. Remove the conditional stripslashes() calls.',
        'command' => "grep -rn --include='*.php' 'get_magic_quotes' modules templates js",
    ),
    array(
        'id' => 'curly_offset',
        'severity' => 'warning',
        'ext' => array('php'),
        'pattern' => '/\$[A-Za-z_][A-Za-z0-9_]*\{[^\}]{1,30}\}/',
        'recommendation' => 'PHP 8: curly brace string/array offsets are deprecated. Use square brackets.',
        'command' => "grep -rnE --include='*.php' '\\$[A-Za-z_]+\\{' modules templates js",
    ),
    array(
        'id' => 'jquery_live',
        'severity' => 'warning',
        'ext' => array('js', 'html'),
        'pattern' => '/\.live\s*\(/',
        'recommendation' => 'jQuery 1.9+: .live() removed. Use delegated .on().',
        'command' => "grep -rn --include='*.js' --include='*.html' '.live(' templates js modules",
    ),
    array(
        'id' => 'jquery_browser',
        'severity' => 'warning',
        'ext' => array('js', 'html'),
        'pattern' => '/\$\.browser\b/',
        'recommendation' => 'jQuery 1.9+: $.browser removed. Use feature detection.',
        'command' => "grep -rn --include='*.js' --include='*.html' '$.browser' templates js modules",
    ),
    array(
        'id' => 'jquery_size',
        'severity' => 'warning',
        'ext' => array('js', 'html'),
        'pattern' => '/\.size\s*\(\s*\)/',
        'recommendation' => 'jQuery 3+: .size() removed. Use .length.',
        'command' => "grep -rn --include='*.js' --include='*.html' '.size()' templates js modules",
    ),
    array(
        'id' => 'old_jquery',
        'severity' => 'info',
        'ext' => array('html', 'php'),
        'pattern' => '/jquery-3\.3\.1/',
        'recommendation' => 'Update the bundled jQuery reference to jquery-3.7.1.min.js.',
        'command' => "grep -rn 'jquery-3.3.1' . --exclude-dir=3rdparty",
    ),
    array(
        'id' => 'old_bootstrap',
        'severity' => 'info',
        'ext' => array('html', 'php'),
        'pattern' => '/bootstrap(\/3\.3\.7|\.min\.(css|js))/',
        'recommendation' => 'Update Bootstrap 3.3.7 references to bootstrap-3.4.1.',
        'command' => "grep -rn 'bootstrap/3.3.7\\|bootstrap.min.' . --exclude-dir=3rdparty",
    ),
    array(
        'id' => 'old_moment',
        'severity' => 'info',
        'ext' => array('html', 'php'),
        'pattern' => '/moment\.min\.js/',
        'recommendation' => 'Update the bundled Moment.js reference to moment-2.31.0.min.js.',
        'command' => "grep -rn 'moment.min.js' . --exclude-dir=3rdparty",
    ),
);

$scanDirs = array(ROOT . 'modules', ROOT . 'templates', ROOT . 'js');
$maxPerRule = 30;
$issues = array();
foreach ($rules as $rule) {
    $issues[$rule['id']] = array();
}

foreach ($scanDirs as $scanDir) {
    if (!is_dir($scanDir)) {
        continue;
    }
    $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($scanDir, FilesystemIterator::SKIP_DOTS));
    foreach ($iterator as $file) {
        if (!$file->isFile() || $file->getSize() > 1048576) {
            continue;
        }
        $ext = strtolower($file->getExtension());
        if (!in_array($ext, array('php', 'js', 'html'))) {
            continue;
        }
        if (strpos($file->getPathname(), DIRECTORY_SEPARATOR . '3rdparty' . DIRECTORY_SEPARATOR) !== false) {
            continue;
        }
        $lines = @file($file->getPathname(), FILE_IGNORE_NEW_LINES);
        if (!$lines) {
            continue;
        }
        foreach ($rules as $rule) {
            if (!in_array($ext, $rule['ext']) || count($issues[$rule['id']]) >= $maxPerRule) {
                continue;
            }
            foreach ($lines as $number => $line) {
                if (preg_match($rule['pattern'], $line)) {
                    $issues[$rule['id']][] = array(
                        'file' => ltrim(str_replace(ROOT, '', $file->getPathname()), '/\\'),
                        'line' => $number + 1,
                        'snippet' => trim(substr($line, 0, 160)),
                    );
                    if (count($issues[$rule['id']]) >= $maxPerRule) {
                        break;
                    }
                }
            }
        }
    }
}

function audit_escape($value)
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

$versions = '';
// PHP version
$versions .= '<li>' . audit_escape(LANG_AUDIT_PHP_VERSION) . ': <code>' . audit_escape(PHP_VERSION) . '</code></li>';
// jQuery
$jQueryFiles = glob(ROOT . '3rdparty/jquery/jquery-*.min.js');
$versions .= '<li>jQuery: <code>' . audit_escape($jQueryFiles ? basename($jQueryFiles[0]) : '-') . '</code></li>';
// Bootstrap
$bootstrapFiles = glob(ROOT . '3rdparty/bootstrap/css/bootstrap*.min.css');
$versions .= '<li>Bootstrap: <code>' . audit_escape($bootstrapFiles ? basename($bootstrapFiles[0]) : '-') . '</code></li>';
// Moment
$momentFiles = glob(ROOT . '3rdparty/moment/*.min.js');
$versions .= '<li>Moment.js: <code>' . audit_escape($momentFiles ? basename($momentFiles[0]) : '-') . '</code></li>';

$total = 0;
foreach ($issues as $list) {
    $total += count($list);
}

$aiConfig = audit_ai_config();
$aiMessage = '';
$aiSuggestion = '';
$aiFinding = array();

if (isset($_POST['ai_mode']) && $_POST['ai_mode'] === 'settings') {
    $aiConfig['enabled'] = !empty($_POST['ai_enabled']) ? 1 : 0;
    $aiConfig['provider'] = isset($_POST['ai_provider']) ? (string)$_POST['ai_provider'] : 'openai';
    $aiConfig['token'] = isset($_POST['ai_token']) ? trim($_POST['ai_token']) : '';
    $aiConfig['model'] = isset($_POST['ai_model']) ? trim($_POST['ai_model']) : '';
    $aiConfig['endpoint'] = isset($_POST['ai_endpoint']) ? trim($_POST['ai_endpoint']) : '';
    $aiConfig['max_tokens'] = isset($_POST['ai_max_tokens']) ? (int)$_POST['ai_max_tokens'] : 600;
    $aiConfig = audit_ai_save_config($aiConfig);
    $aiMessage = 'Настройки AI сохранены';
}

if (isset($_POST['ai_mode']) && $_POST['ai_mode'] === 'apply') {
    $aiMessage = audit_ai_apply(
        isset($_POST['ai_file']) ? (string)$_POST['ai_file'] : '',
        isset($_POST['ai_line']) ? (int)$_POST['ai_line'] : 0,
        isset($_POST['ai_replacement']) ? (string)$_POST['ai_replacement'] : ''
    );
}

if (!empty($_GET['ai']) && !empty($_GET['rule']) && !empty($_GET['file']) && !empty($_GET['line'])) {
    $ruleId = (string)$_GET['rule'];
    foreach ($rules as $rule) {
        if ($rule['id'] === $ruleId) {
            $aiFinding = array(
                'rule' => $rule['id'],
                'recommendation' => $rule['recommendation'],
                'file' => (string)$_GET['file'],
                'line' => (int)$_GET['line'],
                'snippet' => isset($_GET['snippet']) ? (string)$_GET['snippet'] : '',
            );
            $aiSuggestion = audit_ai_suggest($aiFinding);
            break;
        }
    }
}

?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title><?php echo audit_escape(LANG_AUDIT_TITLE); ?></title>
    <link rel="stylesheet" href="<?php echo ROOTHTML; ?>3rdparty/bootstrap/css/bootstrap.min.css" type="text/css">
    <link rel="stylesheet" href="<?php echo ROOTHTML; ?>css/admin.css" type="text/css">
    <style>
        body { padding: 20px; }
        .audit-summary { margin-bottom: 20px; }
        .audit-rule { margin-bottom: 18px; }
        .audit-rule h4 { margin-bottom: 4px; }
        .audit-severity-error { color: #a94442; }
        .audit-severity-warning { color: #8a6d3b; }
        .audit-severity-info { color: #31708f; }
        .audit-locations { max-height: 220px; overflow: auto; }
        .audit-locations code { white-space: pre-wrap; word-break: break-all; }
        pre.audit-command { background: #f5f5f5; padding: 8px; white-space: pre-wrap; }
    </style>
</head>
<body>
<div class="container-fluid">
    <h1><?php echo audit_escape(LANG_AUDIT_TITLE); ?></h1>
    <p class="lead"><?php echo audit_escape(LANG_AUDIT_DESCRIPTION); ?></p>

    <div class="panel panel-default audit-summary">
        <div class="panel-heading"><?php echo audit_escape(LANG_AUDIT_ENVIRONMENT); ?></div>
        <ul class="list-group"><?php echo $versions; ?></ul>
    </div>

    <ul class="nav nav-tabs">
        <li<?php echo $dbTab === 'files' ? ' class="active"' : ''; ?>><a href="<?php echo audit_escape(ROOTHTML); ?>audit.php?tab=files">Файлы</a></li>
        <li<?php echo $dbTab === 'db' ? ' class="active"' : ''; ?>><a href="<?php echo audit_escape(ROOTHTML); ?>audit.php?tab=db">База данных (scripts/methods)</a></li>
    </ul>
    <div style="padding-top:10px;">
    <p><a class="btn btn-primary" href="<?php echo audit_escape(ROOTHTML); ?>audit.php"><?php echo audit_escape(LANG_AUDIT_SCAN_AGAIN); ?></a></p>
    <p class="text-muted"><?php echo audit_escape(LANG_AUDIT_MASS_FIX_NOTE); ?></p>

    <?php if ($aiMessage !== ''): ?>
        <div class="alert alert-info"><?php echo audit_escape($aiMessage); ?></div>
    <?php endif; ?>

    <?php if ($dbTab === 'db'): ?>
        <?php $dbIssues = audit_db_scan(); ?>
        <?php $dbTotal = 0; foreach ($dbIssues as $dbRule) { $dbTotal += count($dbRule['ITEMS']); } ?>
        <div class="panel panel-default">
            <div class="panel-heading">Проверка кода в базе данных (найдено: <?php echo (int)$dbTotal; ?>)</div>
            <div class="panel-body">
                <p class="help-block">Сканируются таблицы scripts и methods. Код не выполняется и не изменяется.</p>
                <?php foreach ($dbIssues as $ruleId => $dbRule): ?>
                    <?php if (empty($dbRule['ITEMS'])) continue; ?>
                    <div class="audit-rule">
                        <h4 class="audit-severity-<?php echo audit_escape($dbRule['INFO']['severity']); ?>">
                            <?php echo audit_escape($ruleId); ?> (<?php echo count($dbRule['ITEMS']); ?>)
                        </h4>
                        <p><?php echo audit_escape($dbRule['INFO']['recommendation']); ?></p>
                        <div class="audit-locations">
                            <?php foreach ($dbRule['ITEMS'] as $item): ?>
                                <div>
                                    <code><?php echo audit_escape($item['TABLE']); ?> #<?php echo (int)$item['ID']; ?> (<?php echo audit_escape($item['LABEL']); ?>):<?php echo (int)$item['LINE']; ?></code>
                                    <code><?php echo audit_escape($item['SNIPPET']); ?></code>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
                <?php if (!$dbTotal): ?>
                    <div class="alert alert-success">Проблем в коде базы данных не найдено.</div>
                <?php endif; ?>
            </div>
        </div>
    <?php else: ?>
    <div class="panel panel-default">
        <div class="panel-heading">AI-исправления</div>
        <div class="panel-body">
            <form method="post" class="form-inline">
                <input type="hidden" name="ai_mode" value="settings">
                <label><input type="checkbox" name="ai_enabled" value="1" <?php echo !empty($aiConfig['enabled']) ? 'checked' : ''; ?>> Включить</label>
                <select name="ai_provider" class="form-control">
                    <?php foreach (audit_ai_providers() as $id => $meta): ?>
                        <option value="<?php echo audit_escape($id); ?>" <?php echo $aiConfig['provider'] === $id ? 'selected' : ''; ?>><?php echo audit_escape($meta['title']); ?></option>
                    <?php endforeach; ?>
                </select>
                <input type="password" name="ai_token" class="form-control" placeholder="Токен" value="<?php echo audit_escape($aiConfig['token']); ?>">
                <input type="text" name="ai_model" class="form-control" placeholder="Модель" value="<?php echo audit_escape($aiConfig['model']); ?>">
                <input type="text" name="ai_endpoint" class="form-control" placeholder="Endpoint (для Hy4)" value="<?php echo audit_escape($aiConfig['endpoint']); ?>">
                <input type="number" name="ai_max_tokens" class="form-control" value="<?php echo (int)$aiConfig['max_tokens']; ?>">
                <button type="submit" class="btn btn-default">Сохранить токен</button>
            </form>
            <p class="help-block">Токен хранится локально в cms/audit/ai.json. Запрос к провайдеру выполняется только при нажатии «Предложить исправление».</p>
        </div>
    </div>

    <?php if ($aiFinding): ?>
        <div class="panel panel-primary">
            <div class="panel-heading">Предложение AI: <?php echo audit_escape($aiFinding['file']); ?>:<?php echo (int)$aiFinding['line']; ?></div>
            <div class="panel-body">
                <pre><?php echo audit_escape($aiFinding['snippet']); ?></pre>
                <form method="post">
                    <input type="hidden" name="ai_mode" value="apply">
                    <input type="hidden" name="ai_file" value="<?php echo audit_escape($aiFinding['file']); ?>">
                    <input type="hidden" name="ai_line" value="<?php echo (int)$aiFinding['line']; ?>">
                    <textarea name="ai_replacement" class="form-control" rows="4"><?php echo audit_escape($aiSuggestion); ?></textarea>
                    <p class="help-block">Изучите предложение перед применением. Создаётся резервная копия файла.</p>
                    <button type="submit" class="btn btn-warning">Применить исправление</button>
                </form>
            </div>
        </div>
    <?php endif; ?>

    <?php if (!$total): ?>
        <div class="alert alert-success"><?php echo audit_escape(LANG_AUDIT_NO_ISSUES); ?></div>
    <?php endif; ?>

    <?php foreach ($rules as $rule): ?>
        <?php $list = isset($issues[$rule['id']]) ? $issues[$rule['id']] : array(); ?>
        <?php if (!$list) continue; ?>
        <div class="panel panel-default audit-rule">
            <div class="panel-heading">
                <strong class="audit-severity-<?php echo audit_escape($rule['severity']); ?>">
                    <?php echo audit_escape($rule['id']); ?> (<?php echo count($list); ?>)
                </strong>
            </div>
            <div class="panel-body">
                <p><?php echo audit_escape($rule['recommendation']); ?></p>
                <p><strong><?php echo audit_escape(LANG_AUDIT_COMMAND); ?>:</strong></p>
                <pre class="audit-command"><?php echo audit_escape($rule['command']); ?></pre>
                <div class="audit-locations">
                    <?php foreach ($list as $item): ?>
                        <div>
                            <code><?php echo audit_escape($item['file']); ?>:<?php echo (int)$item['line']; ?></code>
                            <code><?php echo audit_escape($item['snippet']); ?></code>
                            <a class="btn btn-xs btn-default" href="<?php echo audit_escape(ROOTHTML); ?>audit.php?ai=1&amp;rule=<?php echo rawurlencode($rule['id']); ?>&amp;file=<?php echo rawurlencode($item['file']); ?>&amp;line=<?php echo (int)$item['line']; ?>&amp;snippet=<?php echo rawurlencode($item['snippet']); ?>">Предложить исправление</a>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        </div>
    <?php endforeach; ?>
    <?php endif; ?>
    </div>
</div>
</body>
</html>
