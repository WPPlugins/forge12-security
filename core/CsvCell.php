<?php
/**
 * One CSV cell that a spreadsheet will read as text.
 *
 * Log exports carry text from requests: user names, paths, user agents. A
 * cell starting with = + - @, or with a tab or carriage return, is taken for a
 * formula by Excel and LibreOffice (CSV injection). Such a cell gets a leading
 * apostrophe, the usual way to say "this is text"; every cell is quoted.
 *
 * @package Forge12Security
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

class CsvCell
{
    /**
     * Characters that make a spreadsheet read a cell as a formula.
     */
    private const FORMULA_START = ['=', '+', '-', '@', "\t", "\r"];

    /**
     * Quote one value for a CSV line.
     *
     * @param mixed $value Any scalar; null becomes an empty cell.
     * @return string The quoted, neutralised cell.
     */
    public static function field($value): string
    {
        $text = is_scalar($value) ? (string) $value : '';

        if ('' !== $text && in_array($text[0], self::FORMULA_START, true)) {
            $text = "'" . $text;
        }

        return '"' . str_replace('"', '""', $text) . '"';
    }

    /**
     * One CSV line from a list of values.
     *
     * @param array $values The cells, in order.
     * @return string
     */
    public static function line(array $values): string
    {
        return implode(',', array_map([self::class, 'field'], $values));
    }
}
