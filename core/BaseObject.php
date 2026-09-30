<?php

/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Abstract base class providing error handling and JSON response utilities.
 *
 * @package Forge12Security
 * @since   1.0.0
 */
abstract class BaseObject
{
    private string $last_error_message = '';

    /**
     * Initialize the base object.
     *
     * @since 1.0.0
     */
    public function __construct()
    {
    }

    /**
     * Check whether an error has been recorded.
     *
     * @return bool True if an error message exists.
     * @since 1.0.0
     */
    public function has_error(): bool
    {
        return !empty($this->last_error_message);
    }

    /**
     * Retrieve the last recorded error message.
     *
     * @return string The last error message.
     * @since 1.0.0
     */
    public function get_last_error(): string
    {
        return $this->last_error_message;
    }

    /**
     * Set the last error message.
     *
     * @param string $message The error message to store.
     * @return void
     * @since 1.0.0
     */
    protected function set_last_error_message(string $message): void
    {
        $this->last_error_message = $message;
    }

    /**
     * Check whether this object is an instance of a given class.
     *
     * @param string $className The fully qualified class name to check against.
     * @return bool True if this object is an instance of the specified class.
     * @since 1.0.0
     */
    public function is_type(string $className): bool
    {
        return $this instanceof $className;
    }

    /**
     * Build a JSON-encoded error/status message string.
     *
     * @param string $status            The status label (e.g. 'error', 'success').
     * @param int    $status_code       The numeric status code.
     * @param string $message           The human-readable message.
     * @param array  $additional_parameters Optional extra key-value pairs to include in the response.
     * @return string JSON-encoded string.
     * @since 1.0.0
     */
    protected function getJsonEncodedErrorMessage(string $status, int $status_code, string $message, array $additional_parameters = []): string
    {
        foreach ($additional_parameters as $key => $value) {
            if (is_string($value)) {
                $additional_parameters[$key] = esc_html($value);
            }
        }

        return wp_json_encode((object)[
            'status'      => esc_attr($status),
            'status_code' => (int)$status_code,
            'message'     => esc_attr($message),
            'response'    => $additional_parameters,
        ]);
    }

    /**
     * Output a JSON response and terminate execution.
     *
     * @param string $status            The status label.
     * @param int    $status_code       The numeric status code.
     * @param string $message           The human-readable message.
     * @param array  $additional_parameters Optional extra key-value pairs to include in the response.
     * @return void
     * @since 1.0.0
     */
    protected function die_json(string $status, int $status_code, string $message, array $additional_parameters = []): void
    {
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Output is JSON-encoded and escaped via getJsonEncodedErrorMessage.
        echo $this->getJsonEncodedErrorMessage($status, $status_code, $message, $additional_parameters);
        exit;
    }
}
