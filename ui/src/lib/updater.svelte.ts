// Auto-updater is disabled in this personal fork to prevent external update fetches or installs.
import { toast } from './player.svelte';
import { t } from './i18n.svelte';
import { openExternal } from './api';

const RELEASES_URL = 'https://github.com/Random01-01/limusic/releases/latest';

export const QUIET_INTERVAL_MS = 6 * 60 * 60 * 1000;

export const updateState = $state({
	available: null as { version: string; rollback: boolean } | null,
	canInstall: false,
	checking: false,
	installing: false
});

export function availableMessage(a: { version: string; rollback: boolean }): string {
	return t(a.rollback ? 'settings.about.rollback_available' : 'settings.about.update_available', {
		version: a.version
	});
}

export async function checkForUpdatesQuiet() {
	// Disabled in personal fork.
}

export async function recheckForUpdates() {
	updateState.available = null;
}

export async function checkForUpdatesInteractive(): Promise<{ message: string; error: boolean }> {
	return {
		message: 'Auto-updates are disabled in this personal fork. Update manually via GitHub Actions.',
		error: false
	};
}

export function openDownloadPage() {
	openExternal(RELEASES_URL).catch((e) => toast.error(t('toasts.browser_failed', { error: String(e) })));
}

export async function installUpdate() {
	// Disabled in personal fork.
}
