<?php
/**
 * Опциональные AI-подсказки для модуля аудита.
 * Никаких внешних библиотек: запросы идут напрямую к выбранному провайдеру.
 */

function audit_ai_providers()
{
    return array(
        'openai' => array('title' => 'OpenAI', 'endpoint' => 'https://api.openai.com/v1/chat/completions', 'model' => 'gpt-4o-mini', 'format' => 'openai'),
        'claude' => array('title' => 'Claude', 'endpoint' => 'https://api.anthropic.com/v1/messages', 'model' => 'claude-3-5-haiku-latest', 'format' => 'claude'),
        'kimi' => array('title' => 'Kimi', 'endpoint' => 'https://api.moonshot.cn/v1/chat/completions', 'model' => 'moonshot-v1-8k', 'format' => 'openai'),
        'deepseek' => array('title' => 'DeepSeek', 'endpoint' => 'https://api.deepseek.com/v1/chat/completions', 'model' => 'deepseek-chat', 'format' => 'openai'),
        'hy4' => array('title' => 'Hy4', 'endpoint' => '', 'model' => 'hy4-flash-free', 'format' => 'openai'),
        'gemini' => array('title' => 'Gemini', 'endpoint' => 'https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent', 'model' => 'gemini-2.0-flash', 'format' => 'gemini'),
        'devstrale' => array('title' => 'Devstrale', 'endpoint' => 'https://api.mistral.ai/v1/chat/completions', 'model' => 'devstral-small-latest', 'format' => 'openai'),
        'qwen' => array('title' => 'Qwen', 'endpoint' => 'https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions', 'model' => 'qwen-plus', 'format' => 'openai'),
    );
}

function audit_ai_default_config()
{
    return array(
        'enabled' => 0,
        'provider' => 'openai',
        'token' => '',
        'model' => '',
        'endpoint' => '',
        'max_tokens' => 600,
    );
}

function audit_ai_base_path()
{
    return ROOT . 'cms' . DIRECTORY_SEPARATOR . 'audit' . DIRECTORY_SEPARATOR;
}

function audit_ai_config()
{
    $config = audit_ai_default_config();
    $file = audit_ai_base_path() . 'ai.json';
    if (!is_file($file)) {
        return $config;
    }
    $saved = json_decode(@file_get_contents($file), true);
    if (!is_array($saved)) {
        return $config;
    }
    foreach ($config as $key => $value) {
        if (array_key_exists($key, $saved)) {
            $config[$key] = $saved[$key];
        }
    }
    return $config;
}

function audit_ai_save_config($config)
{
    $defaults = audit_ai_default_config();
    $clean = array();
    foreach ($defaults as $key => $default) {
        $clean[$key] = isset($config[$key]) ? $config[$key] : $default;
    }
    $clean['enabled'] = empty($clean['enabled']) ? 0 : 1;
    $clean['max_tokens'] = max(100, min(2000, (int)$clean['max_tokens']));
    if (!is_dir(audit_ai_base_path())) {
        @mkdir(audit_ai_base_path(), 0755, true);
    }
    file_put_contents(audit_ai_base_path() . 'ai.json', json_encode($clean, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
    return $clean;
}

function audit_ai_provider_config($provider, $config = null)
{
    $providers = audit_ai_providers();
    if (!isset($providers[$provider])) {
        return array();
    }
    if ($config === null) {
        $config = audit_ai_config();
    }
    $result = $providers[$provider];
    $result['token'] = $config['token'];
    $result['model'] = !empty($config['model']) ? $config['model'] : $result['model'];
    $result['endpoint'] = !empty($config['endpoint']) ? $config['endpoint'] : $result['endpoint'];
    $result['max_tokens'] = $config['max_tokens'];
    return $result;
}

function audit_ai_http_post($url, $payload, $headers)
{
    if (!function_exists('curl_init')) {
        return 'Для AI-запросов требуется расширение curl';
    }
    $curl = curl_init($url);
    curl_setopt($curl, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($curl, CURLOPT_TIMEOUT, 60);
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true);
    curl_setopt($curl, CURLOPT_POST, true);
    curl_setopt($curl, CURLOPT_POSTFIELDS, json_encode($payload, JSON_UNESCAPED_UNICODE));
    curl_setopt($curl, CURLOPT_HTTPHEADER, $headers);
    $body = curl_exec($curl);
    $error = curl_error($curl);
    curl_close($curl);
    if ($body === false) {
        return 'Ошибка запроса: ' . $error;
    }
    return $body;
}

function audit_ai_extract_text($response, $format)
{
    $data = json_decode($response, true);
    if (!is_array($data)) {
        return $response;
    }
    if ($format === 'claude') {
        if (isset($data['content'][0]['text'])) {
            return $data['content'][0]['text'];
        }
    } elseif ($format === 'gemini') {
        if (isset($data['candidates'][0]['content']['parts'][0]['text'])) {
            return $data['candidates'][0]['content']['parts'][0]['text'];
        }
    } elseif (isset($data['choices'][0]['message']['content'])) {
        return $data['choices'][0]['message']['content'];
    }
    if (isset($data['error']['message'])) {
        return 'Ошибка провайдера: ' . $data['error']['message'];
    }
    return $response;
}

function audit_ai_suggest($finding)
{
    $config = audit_ai_config();
    if (empty($config['enabled']) || $config['token'] === '') {
        return 'AI отключён или не задан токен';
    }
    $provider = audit_ai_provider_config($config['provider'], $config);
    if (!$provider || $provider['endpoint'] === '') {
        return 'Для выбранного провайдера не задан endpoint';
    }

    $prompt = "You are a MajorDoMo core compatibility expert. Fix the following issue.\n"
        . "Return ONLY the corrected single line of code, without markdown or explanations.\n"
        . "Check: " . $finding['rule'] . "\n"
        . "Recommendation: " . $finding['recommendation'] . "\n"
        . "File: " . $finding['file'] . ":" . $finding['line'] . "\n"
        . "Line: " . $finding['snippet'] . "\n";

    if ($provider['format'] === 'claude') {
        $payload = array(
            'model' => $provider['model'],
            'max_tokens' => (int)$provider['max_tokens'],
            'messages' => array(array('role' => 'user', 'content' => $prompt)),
        );
        $headers = array(
            'Content-Type: application/json',
            'x-api-key: ' . $provider['token'],
            'anthropic-version: 2023-06-01',
        );
    } elseif ($provider['format'] === 'gemini') {
        $payload = array('contents' => array(array('parts' => array(array('text' => $prompt)))));
        $headers = array('Content-Type: application/json');
        $url = $provider['endpoint'] . '?key=' . rawurlencode($provider['token']);
        $response = audit_ai_http_post($url, $payload, $headers);
        return trim(audit_ai_extract_text($response, $provider['format']));
    } else {
        $payload = array(
            'model' => $provider['model'],
            'max_tokens' => (int)$provider['max_tokens'],
            'messages' => array(
                array('role' => 'system', 'content' => 'Return only corrected code, no markdown.'),
                array('role' => 'user', 'content' => $prompt),
            ),
        );
        $headers = array(
            'Content-Type: application/json',
            'Authorization: Bearer ' . $provider['token'],
        );
    }
    $response = audit_ai_http_post($provider['endpoint'], $payload, $headers);
    return trim(audit_ai_extract_text($response, $provider['format']));
}

function audit_ai_apply($file, $line, $replacement)
{
    $line = (int)$line;
    $replacement = str_replace(array("\r", "\n"), ' ', trim((string)$replacement));
    if ($line < 1 || $replacement === '') {
        return 'Неверные параметры исправления';
    }
    $root = realpath(ROOT);
    $path = realpath($file);
    if ($path === false || $root === false || strpos($path, $root . DIRECTORY_SEPARATOR) !== 0) {
        return 'Файл вне каталога проекта';
    }
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    if (!in_array($ext, array('php', 'js', 'html'))) {
        return 'Неподдерживаемый тип файла';
    }
    if (strpos($path, DIRECTORY_SEPARATOR . '3rdparty' . DIRECTORY_SEPARATOR) !== false) {
        return '3rdparty не изменяется';
    }
    $lines = @file($path);
    if (!$lines || $line > count($lines)) {
        return 'Строка не найдена';
    }
    $backupDir = audit_ai_base_path() . 'backups';
    if (!is_dir($backupDir)) {
        @mkdir($backupDir, 0755, true);
    }
    $backup = $backupDir . DIRECTORY_SEPARATOR . basename($path) . '.' . date('YmdHis') . '.bak';
    @copy($path, $backup);
    $lines[$line - 1] = $replacement . "\n";
    file_put_contents($path, implode('', $lines));
    return 'Исправлено. Резервная копия: ' . str_replace(ROOT, '', $backup);
}
