import type { State } from '@/bridge';

// The settings of the policy of the person, of the configuration of the
// computer and of that of its organisation, by their name in the documents
// (contracts/policy): what the MDM locks says them (state.locked), the
// three documents naming theirs apart.
export type SettingKey =
  // The policy of the person.
  | 'allowedDevices' | 'archipelagos' | 'askDevices' | 'automaticBackups' | 'automaticBackupsKept' | 'backupHours' | 'batteryPercentage' | 'bluetooth' | 'bluetoothKindsOff'
  | 'cable' | 'cableAccount' | 'camera' | 'captivePortal' | 'catalogs' | 'catalogTokens' | 'certificateNotice' | 'clipboardSending' | 'codeMin' | 'defaultIslet' | 'deniedDevices'
  | 'fileSending' | 'highContrast' | 'homeCards' | 'homeEnvironmentOrder' | 'homeGroupOrder' | 'idleLock' | 'idleLockPublic' | 'isletChanges' | 'isletCopies' | 'isletRemovals' | 'isletResets'
  | 'isletGraphics3d' | 'isletSecureBoot' | 'isletFilesDisabled' | 'islets' | 'keyboardLayout' | 'keyboardRepeat' | 'lend' | 'lidLock' | 'lidLockPublic' | 'lockOff' | 'lockOffPublic' | 'microphone'
  | 'naturalScroll' | 'networkKinds' | 'pinMin' | 'pointerAcceleration' | 'pointerLeftHanded' | 'pointerSpeed' | 'portalMinutes' | 'portalPages' | 'optimizeOnBattery' | 'powerProfile' | 'publicPlace'
  | 'prepareUpdateKey' | 'reducedUsbAudio' | 'screenOff' | 'screenReader' | 'screenReaderSpeed' | 'securityKey' | 'speakers' | 'startupSound' | 'stayAwake' | 'stayAwakePublic' | 'usb'
  | 'touchpadTapToClick' | 'touchpadDisableWhileTyping' | 'touchpadDisableWithMouse'
  | 'usbKindsOff' | 'voiceEnhancement' | 'vpn' | 'vpns' | 'wavesHidden' | 'wavesStill' | 'welcome' | 'wifi' | 'wifiNetworks'
  // The configuration of the computer.
  | 'adminCodeRequired' | 'adminMinutes' | 'batteryShutdown' | 'batteryWarning' | 'blockedModules' | 'bluetoothBeforeOpening' | 'computerVpn' | 'export' | 'fixedAddresses' | 'hardwareOff' | 'import' | 'inventoryNumber' | 'journalRetention' | 'timeServers' | 'localAddresses' | 'localAdministration'
  | 'isolation' | 'memoryReserve' | 'publicName' | 'secureJournal' | 'startHighContrast' | 'startScreenOff' | 'startScreenReader'
  | 'startSound' | 'startVoiceSpeed' | 'updateBootMinutes' | 'updateCheckHours' | 'updateDownloadDeferral' | 'updateDownloadMiB' | 'updateInstallDays' | 'updateReturn' | 'updateSource'
  | 'updateMaxAge' | 'updateNoticeMinutes'
  // The configuration of the organisation.
  | 'name' | 'logo' | 'support' | 'publicCatalogs' | 'revokedKeys' | 'background' | 'backgroundFixed';

// Who set what the person cannot change (AGENTS.md, « Verrouillage »):
// « par votre organisation » when the MDM locks it, for her or for
// everyone, every one of the settings keys the sentence speaks of; « par
// l’administrateur » otherwise, for what the local administrator fixed
// (administrator mode, organisation file, import). Never the name of the
// organisation. osixia-atoll-agent decides; this only says.
export const setBy = (state: State | null | undefined, keys: SettingKey | readonly SettingKey[]) => {
  const all = typeof keys === 'string' ? [keys] : keys;
  return all.length > 0 && all.every(key => state?.locked?.[key]) ? 'par votre organisation' : 'par l’administrateur';
};

// Whether the MDM locks key for everyone: nobody changes it on this
// computer, the administrator mode included (ARCHITECTURE.md 8.2).
export const lockedForAll = (state: State | null | undefined, key: SettingKey) => state?.locked?.[key] === 'all';

// The name of the organisation that manages the computer, empty standalone.
export const organizationName = (state: State | null | undefined) => state?.organization?.name ?? '';
