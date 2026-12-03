/**
 * Woher der Regelsatz kommt, wie alt er ist, und wie man ihn abschaltet.
 *
 * Die wichtigste Zeile hier ist der Kanal. Eine freie Lizenz bekommt Regeln,
 * die dreißig Tage alt sind — das ist so gewollt und kein Fehler, aber es
 * gehört sichtbar auf diese Seite und nicht in eine Fußnote. Wer es erst
 * erfährt, wenn eine frische Sorte Schadcode durchgekommen ist, hat es zu spät
 * erfahren.
 *
 * Der zweite Zweck ist der Not-Aus. Ein signierter Ausdruck mit katastrophalem
 * Backtracking legt eine Seite genauso lahm wie ein gefälschter, und er kommt
 * viel wahrscheinlicher von uns als von einem Angreifer. Wer das vermutet,
 * muss den Feed in einem Klick loswerden können, ohne auf ein Plugin-Update zu
 * warten.
 *
 * @since 3.4.5
 */
import { useState, useEffect, useCallback } from '@wordpress/element';
import { __, sprintf } from '@wordpress/i18n';
import Card from './Card';
import Toggle from './Toggle';
import { showToast } from './Toast';
import useApi from '../hooks/useApi';
import useSettings from '../hooks/useSettings';

/** "2026-08-23 14:05:11" -> "2026-08-23 14:05" */
const shortTime = ( value ) =>
	typeof value === 'string' && value !== '' ? value.slice( 0, 16 ).replace( 'T', ' ' ) : '—';

const RuleFeed = () => {
	const { get, post } = useApi();
	const { settings, saveSettings } = useSettings();

	const [ state, setState ] = useState( null );
	const [ busy, setBusy ] = useState( false );

	const load = useCallback( async () => {
		try {
			setState( await get( '/scanner/feed' ) );
		} catch ( e ) {
			// Kein Toast: Wer diese Karte nicht laden kann, hat größere Sorgen,
			// und eine Fehlermeldung über den Regelstand ist dann nur Lärm.
			setState( { available: false } );
		}
	}, [ get ] );

	useEffect( () => {
		load();
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [] );

	const fetchNow = async () => {
		setBusy( true );

		try {
			const result = await post( '/scanner/feed/fetch' );

			setState( result.state || null );
			showToast(
				result.message || __( 'Checked.', 'forge12-security' ),
				result.status === 'applied' ? 'success' : 'info'
			);
		} catch ( e ) {
			showToast( e?.message || __( 'The check failed.', 'forge12-security' ), 'error' );
		} finally {
			setBusy( false );
		}
	};

	if ( ! state?.available ) {
		return null;
	}

	const enabled = !! settings.signature_feed_enabled;

	return (
		<Card title={ __( 'Rule updates', 'forge12-security' ) }>
			<p className="f12-text-secondary" style={ { marginTop: 0 } }>
				{ __(
					'Malware signatures and firewall rules that arrive between releases. Every set is signed; one that does not verify is refused and the rules already in place stay.',
					'forge12-security'
				) }
			</p>

			{ ! state.verifiable && (
				<p className="f12-notice f12-notice--warning">
					{ __(
						'This server has no sodium extension, so a signature cannot be checked. Nothing is downloaded — the rules shipped with the plugin remain in use.',
						'forge12-security'
					) }
				</p>
			) }

			{ state.verifiable && ! state.licensed && (
				<p className="f12-notice">
					{ __(
						'Without a licence this site is served the rule set published 30 days ago. It is fetched, checked and applied exactly the same way — only the age differs.',
						'forge12-security'
					) }
				</p>
			) }

			{ state.channel === 'delayed' && (
				<p className="f12-notice f12-notice--warning">
					{ __(
						'These rules are the set published 30 days ago. A paid licence receives the current one — which matters most in the days right after a new kind of attack appears.',
						'forge12-security'
					) }
				</p>
			) }

			{ /* Past its date or switched off, a rule set is no longer in force
			     (F12S-30). The server words it; the table below would otherwise
			     read as rules that still apply. */ }
			{ state.notice && (
				<p className="f12-notice f12-notice--warning" role="status">
					{ state.notice }
				</p>
			) }

			{ state.seq > 0 ? (
				<table className="f12-kv" style={ { width: '100%', borderCollapse: 'collapse', fontSize: 13 } }>
					<tbody>
						<tr>
							<td style={ { padding: '5px 0' } }>
								{ state.expired || state.withdrawn
									? __( 'Rules in the last set', 'forge12-security' )
									: __( 'Rules in use', 'forge12-security' ) }
							</td>
							<td style={ { padding: '5px 0', textAlign: 'right', fontWeight: 600 } }>
								{ state.rules }
								{ state.refused > 0 && (
									<span className="f12-text-secondary" style={ { fontWeight: 400 } }>
										{ ' ' }
										{ sprintf(
											/* translators: %d: number of rules left out */
											__( '(%d left out)', 'forge12-security' ),
											state.refused
										) }
									</span>
								) }
							</td>
						</tr>
						<tr>
							<td style={ { padding: '5px 0' } }>{ __( 'Published', 'forge12-security' ) }</td>
							<td style={ { padding: '5px 0', textAlign: 'right' } }>{ state.published || '—' }</td>
						</tr>
						<tr>
							<td style={ { padding: '5px 0' } }>{ __( 'Last checked', 'forge12-security' ) }</td>
							<td style={ { padding: '5px 0', textAlign: 'right' } }>{ shortTime( state.fetched_at ) }</td>
						</tr>
						<tr>
							<td style={ { padding: '5px 0' } }>{ __( 'Channel', 'forge12-security' ) }</td>
							<td style={ { padding: '5px 0', textAlign: 'right' } }>
								{ state.channel === 'current'
									? __( 'current', 'forge12-security' )
									: state.channel === 'delayed'
									? __( '30 days behind', 'forge12-security' )
									: '—' }
							</td>
						</tr>
					</tbody>
				</table>
			) : (
				<p className="f12-text-secondary">
					{ __(
						'No rule set has been taken on yet. The plugin is using the signatures it shipped with.',
						'forge12-security'
					) }
				</p>
			) }

			{ state.refused > 0 && (
				<p className="f12-text-secondary" style={ { fontSize: 12 } }>
					{ __(
						'Rules that were left out did not survive the trial run — a pattern that will not compile, or one slow enough to be a risk on a real file. The rest of the set is in use.',
						'forge12-security'
					) }
				</p>
			) }

			<div style={ { display: 'flex', gap: 12, alignItems: 'center', marginTop: 16, flexWrap: 'wrap' } }>
				<button
					type="button"
					className="f12-btn"
					onClick={ fetchNow }
					disabled={ busy || ! enabled || ! state.verifiable }
				>
					{ busy ? __( 'Checking…', 'forge12-security' ) : __( 'Check now', 'forge12-security' ) }
				</button>
			</div>

			<div style={ { marginTop: 16 } }>
				<Toggle
					checked={ enabled }
					onChange={ async ( v ) => {
						await saveSettings( { signature_feed_enabled: v } );
						// Switching off withdraws the set; the notice above says so.
						load();
					} }
					label={ __( 'Accept rule updates', 'forge12-security' ) }
					description={ __(
						'Switch this off to stop downloading rules and fall back to the set shipped with the plugin. That is the way out if a rule ever causes trouble — it takes effect on the next page load, without waiting for an update.',
						'forge12-security'
					) }
				/>
			</div>
		</Card>
	);
};

export default RuleFeed;
