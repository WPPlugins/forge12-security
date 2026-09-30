<?php
/**
 * @package Forge12Security
 * @since   1.0.0
 */

namespace Forge12\Security\Controller;

if (!defined('ABSPATH')) {
    exit;
}

use Forge12\Security\Core\BaseControllerComponent;
use Forge12\Security\Forge12_Security;
use Forge12\Security\Model\Model_SecurityLog;

/**
 * Event logging extension that records security events to the database.
 *
 * Listens on the 'forge12_security/log' action hook and persists events
 * with IP anonymization via the GDPR controller.
 *
 * @since 1.0.0
 */
class Extension_Logging_EventLog extends BaseControllerComponent
{
    /**
     * Register the security event logging hook.
     *
     * @return void
     */
    public function on_init(): void
    {
        // Listen for security events
        add_action('forge12_security/log', [$this, 'log_event'], 10, 4);
    }

    /**
     * Log a security event to the database.
     *
     * @param string $event_type  The event type identifier (e.g. 'login_failed', 'ip_blocked').
     * @param string $description Human-readable description of the event.
     * @param string $severity    Severity level: 'info', 'warning', 'high', or 'critical'.
     * @param array  $details     Optional additional event details.
     * @return void
     */
    public function log_event(string $event_type, string $description, string $severity = 'info', array $details = []): void
    {
        $app = Forge12_Security::getInstance();

        if (!$app->is_module_enabled('logging')) {
            return;
        }

        /** @var ControllerGDPR $gdpr */
        $gdpr = $app->get_controller(ControllerGDPR::class);
        $ip_data = ['hash' => '', 'encrypted' => ''];

        if ($gdpr) {
            $anonymizer = $gdpr->get_extension('ip_anonymizer');
            if ($anonymizer) {
                $client_ip = $anonymizer->get_client_ip();
                $ip_data = $anonymizer->process_ip($client_ip);
            }
        }

        // An event that fires once per request can bury everything else in the
        // log. Callers that know they are in that position ask for a run of
        // repeats to be folded into one row by passing a window in seconds.
        // The instruction itself is never stored.
        $coalesce_window = (int) ($details['coalesce_window'] ?? 0);
        unset($details['coalesce_window']);

        if ($coalesce_window > 0) {
            $folded = (new Model_SecurityLog($app))->coalesce_repeat(
                $event_type,
                $ip_data['hash'],
                $coalesce_window,
                $description,
                $severity,
                $details
            );

            if ($folded) {
                // Deliberately no event_logged here. The point of folding is
                // that the hundredth identical request is not news; firing the
                // notification chain for it would keep the flood, just one
                // layer up.
                return;
            }
        }

        $log = new Model_SecurityLog($app, [
            'event_type'   => $event_type,
            'severity'     => $severity,
            'ip_hash'      => $ip_data['hash'],
            'ip_encrypted' => $ip_data['encrypted'],
            'user_id'      => get_current_user_id(),
            'description'  => $description,
            'details'       => !empty($details) ? wp_json_encode($details) : '',
        ]);

        $log->save();

        // Trigger notification if needed.
        //
        // The row id travels with the event as a fifth argument. A listener that
        // both delivers an event now and can be asked to hand it over again
        // later — the monitoring webhooks do exactly that — needs one identifier
        // that is the same on both routes. Without it the second copy carries a
        // fresh random nonce, the receiver cannot tell it from a new event, and
        // catching up after an outage means duplicating everything that did get
        // through. Listeners that declared four arguments are unaffected.
        do_action('forge12_security/event_logged', $event_type, $severity, $description, $details, $log->get_id());
    }
}
