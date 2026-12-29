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
    private static string $declared = '';
    /** @var array<string, array<string, true>> by folder: the functions that its files declare or need called directly */
    private static array $kept = [];

    public static function start(): void
    {
        if (self::$started || !class_exists(ClassLoader::class, false)) {
            return;
        }
        self::$started = true;
        $names = implode('|', array_keys(Calls::JUDGED));
        self::$pattern = '/(?<![\w\\\\>:$])(?:' . $names . ')\s*+\(/i';
        self::$declared = '/\bfunction\s++(?:&\s*+)?(?:' . $names . ')\s*+\(/i';
        spl_autoload_register(self::before(...), true, true);
    }

    private static function before(string $class): void
    {
        if (str_starts_with($class, 'Wiqa\\') && is_file(dirname(__DIR__) . '/' . strtr(substr($class, 5), '\\', '/') . '.php')) {
            return; // one of our own
        }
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
            if (function_exists($function) && !function_exists("$namespace\\$function") && !isset(self::keptBy($folder, $namespace)[$function])) {
                eval(self::code($namespace, $function));
            }
        }
    }

    /**
     * The names that stay PHP's or the app's own for the classes of a folder. The app may declare such a function itself, in
     * a file that it reads later: a second one would end the request. And PHP leaves $http_response_header where its own
     * function is called, so code that reads it has to call that one directly.
     *
     * @return array<string, true>
     */
    private static function keptBy(string $folder, string $namespace): array
    {
        $kept = [];
        // functions of App\Shop stand in the folder of its classes, or in one above it that is still a part of the app
        for ($up = substr_count($namespace, '\\') + 1; $up >= 0 && basename($folder) !== 'vendor'; $up--) {
            $kept += self::$kept[$folder] ??= self::keptIn($folder);
            if (is_file("$folder/composer.json") || dirname($folder) === $folder) {
                break;
            }
            $folder = dirname($folder);
        }
        return $kept;
    }

    /** @return array<string, true> */
    private static function keptIn(string $folder): array
    {
        $kept = [];
        foreach (glob(addcslashes($folder, '[]*?') . '/*.php') ?: [] as $file) {
            $code = (string) @file_get_contents($file);
            $reads = str_contains($code, '$http_response_header');
            if (!$reads && preg_match(self::$declared, $code) !== 1) {
                continue;
            }
            [$tokens, $class, $depth] = [self::tokens($code), null, 0]; // the depth at which the class around it began
            foreach ($tokens as $i => $token) {
                if ($token->is(T_VARIABLE) && $token->text === '$http_response_header') {
                    $kept += array_fill_keys(Calls::TELLS_HEADERS, true);
                } elseif ($token->is([T_CLASS, T_TRAIT, T_INTERFACE, T_ENUM]) && !($tokens[$i - 1] ?? null)?->is(T_DOUBLE_COLON)) {
                    $class ??= $depth;
                } elseif ($token->is(['{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES])) {
                    $depth++;
                } elseif ($token->text === '}') {
                    $class = --$depth === $class ? null : $class;
                } elseif ($class === null && $token->is(T_FUNCTION)) {
                    $name = $tokens[$i + 1] ?? null;
                    $name = $name?->text === '&' ? $tokens[$i + 2] ?? null : $name;
                    $kept[strtolower($name->text ?? '')] = true;
                }
            }
        }
        return $kept;
    }

    /** @return list<\PhpToken> without blanks and comments */
    private static function tokens(string $code): array
    {
        return array_values(array_filter(\PhpToken::tokenize($code), static fn (\PhpToken $one): bool => !$one->isIgnorable()));
    }

    /** @return iterable<array{string, string}> the namespace and the name of each call that asks its namespace first */
    private static function calls(string $code): iterable
    {
        [$namespace, $before, $named] = ['', null, false];
        $tokens = self::tokens($code);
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
