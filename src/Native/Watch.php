<?php

declare(strict_types=1);

namespace Wiqa\Native;

use Composer\Autoload\ClassLoader;

/**
 * A library cannot replace PHP's own functions, but code in a namespace that calls exec() asks for App\Some\exec() first. So
 * right before composer loads a class of the app that calls one of them, that name is given a function that judges the call
 * and passes it on. Nothing is rewritten, and code that calls none of them stays as it is.
 *
 * Not reached: \exec(), use function exec, code without a namespace, and files that composer does not load as a class.
 */
final class Watch
{
    private static bool $started = false;
    /** Any of the names, before the file is read word by word. */
    private static string $pattern = '';
    /** @var array<string, bool> by namespace */
    private static array $told = [];

    public static function start(): void
    {
        if (self::$started || !class_exists(ClassLoader::class, false)) {
            return;
        }
        self::$started = true;
        self::$pattern = '/(?<![\w\\\\>:$])(?:' . implode('|', array_keys(Calls::JUDGED)) . ')\s*+\(/i';
        spl_autoload_register(self::before(...), true, true);
    }

    private static function before(string $class): void
    {
        foreach (ClassLoader::getRegisteredLoaders() as $vendor => $loader) {
            $file = $loader->findFile($class);
            if ($file === false) {
                continue;
            }
            $real = realpath($file);
            if ($real !== false && !str_starts_with($real, realpath($vendor) . DIRECTORY_SEPARATOR) && !str_starts_with($real, dirname(__DIR__) . DIRECTORY_SEPARATOR)) {
                self::prepare((string) @file_get_contents($real), dirname($real));
            }
            return;
        }
    }

    /** Gives each namespace of this code the functions that it calls. */
    public static function prepare(string $code, string $folder): void
    {
        if (preg_match(self::$pattern, $code) !== 1) {
            return;
        }
        foreach (self::calls($code) as [$namespace, $function]) {
            if (function_exists($function) && !function_exists("$namespace\\$function") && !(self::isTold($namespace, $folder) && Calls::tellsHeaders($function))) {
                eval(self::code($namespace, $function));
            }
        }
    }

    /**
     * Does code of this namespace read $http_response_header? PHP sets it where its own function is called, so there that one
     * has to be called directly.
     */
    private static function isTold(string $namespace, string $folder): bool
    {
        return self::$told[$namespace] ??= array_filter(glob("$folder/*.php") ?: [],
            static fn (string $file): bool => str_contains((string) @file_get_contents($file), 'http_response_header')) !== [];
    }

    /** @return iterable<array{string, string}> the namespace and the name of each call that asks its namespace first */
    private static function calls(string $code): iterable
    {
        [$namespace, $before, $named] = ['', null, false];
        $tokens = array_values(array_filter(\PhpToken::tokenize($code), static fn (\PhpToken $one): bool => !$one->isIgnorable()));
        foreach ($tokens as $i => $token) {
            if ($named) {
                $namespace = $token->is([T_STRING, T_NAME_QUALIFIED]) ? $token->text : ($token->is(T_NS_SEPARATOR) ? $namespace : '');
                $named = false;
            } elseif ($token->is(T_NAMESPACE)) {
                $named = true;
            } elseif ($namespace !== '' && $token->is(T_STRING) && ($tokens[$i + 1] ?? null)?->text === '('
                && !($before?->is([T_FUNCTION, T_NEW, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON]) ?? false)
                && isset(Calls::JUDGED[$name = strtolower($token->text)])) {
                yield [$namespace, $name];
            }
            $before = $token;
        }
    }

    /** Takes what PHP's own function takes, under the same names, and by reference where that does. */
    private static function code(string $namespace, string $function): string
    {
        $places = (new \ReflectionFunction($function))->getParameters();
        $calls = '\\' . Calls::class . "::judge('$function', ";
        if (array_filter($places, static fn (\ReflectionParameter $one): bool => $one->isPassedByReference()) === []) {
            return "namespace $namespace; function $function(...\$given) { $calls\$given); return \\$function(...\$given); }";
        }
        $names = implode(', ', array_map(static fn (\ReflectionParameter $one): string => '$' . $one->getName(), $places));
        $takes = implode(', ', array_map(static fn (\ReflectionParameter $one): string => ($one->isPassedByReference() ? '&' : '')
            . '$' . $one->getName() . ($one->isOptional() ? ' = ' . var_export($one->getDefaultValue(), true) : ''), $places));
        return "namespace $namespace; function $function($takes) { {$calls}[$names]); return \\$function($names); }";
    }
}
