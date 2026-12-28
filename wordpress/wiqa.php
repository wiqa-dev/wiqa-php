<?php

declare(strict_types=1);

// Copy this file to wp-content/mu-plugins/wiqa.php.
$roots = [ABSPATH, WP_CONTENT_DIR, dirname(rtrim(ABSPATH, '/\\'))];
foreach ($roots as $root) {
    $autoload = rtrim($root, '/\\') . '/vendor/autoload.php';
    if (is_file($autoload)) {
        require_once $autoload;
        break;
    }
}

if (!class_exists(\Wiqa\WordPress\Protect::class)) {
    error_log('wiqa: Composer autoload.php was not found in ABSPATH/vendor, WP_CONTENT_DIR/vendor or the parent of ABSPATH.');
    return;
}

$options = defined('WIQA_OPTIONS') && is_array(WIQA_OPTIONS) ? WIQA_OPTIONS : [];
$options['mode'] = defined('WIQA_MODE') ? WIQA_MODE : ($options['mode'] ?? 'monitor');
\Wiqa\WordPress\Protect::start($options);
