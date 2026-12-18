import { setBy } from '@/lib/organization';
import { useEffect, useState } from 'react';
import { Mouse, MouseLeft, MouseRight } from 'lucide-react';
import { api, type InputOption, type PointerSettings, type State } from '@/bridge';
import { cn } from '@/lib/utils';
import { settingRules } from '@/components/admin-rules';
import { SettingsChoice, SettingsRow, SettingsSection } from '@/components/settings-group';
import { InputLock, inputImposed, SliderRow } from '@/components/keyboard-card';
import { RadioGroup } from '@/components/ui/radio-group';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

type Run = (action: () => Promise<void>) => Promise<void>;

// In the administrator mode, the mouse is set in the policy too (FixLock).
const pointerSetter = (state: State) => settingRules(state) ? api().SetPolicyPointer : api().SetPointer;

const touchpadOptions = [
  ['tapToClick', 'touchpadTapToClick', 'Toucher le pavé tactile pour cliquer', 'le clic par toucher'],
  ['disableWhileTyping', 'touchpadDisableWhileTyping', 'Désactiver le pavé tactile pendant la frappe', 'le réglage du pavé tactile pendant la frappe'],
  ['disableWithMouse', 'touchpadDisableWithMouse', 'Désactiver le pavé tactile quand une souris est branchée', 'le réglage du pavé tactile avec une souris'],
] as const;

export function PointerSection({state, busy, run}: {state: State; busy: boolean; run: Run}) {
  const {error, hasTouchpad, ...current} = state.pointer;
  // The slider moves freely; the speed is applied when it is released.
  const [speed, setSpeed] = useState(current.speed);
  useEffect(() => setSpeed(current.speed), [current.speed]);
  const set = (change: Partial<PointerSettings>) => void run(() => pointerSetter(state)({...current, ...change}));
  const off = (option: InputOption) => busy || !!error || inputImposed(state, option);
  const primaryButton = current.leftHanded ? 'right' : 'left';
  const options: InputOption[] = ['pointerLeftHanded', 'pointerSpeed', 'naturalScroll', 'pointerAcceleration'];
  if (hasTouchpad) options.push(...touchpadOptions.map(([, option]) => option));
  const imposed = options.filter(option => inputImposed(state, option));
  return <SettingsSection icon={<Mouse/>} title={hasTouchpad ? 'Souris et pavé tactile' : 'Souris'}
    description={imposed.length ? `Ces réglages valent partout. Certains sont fixés ${setBy(state, imposed)}.` : 'Ces réglages valent partout.'}>
    {error && <SettingsRow description={<span className="text-destructive">{error}</span>}/>}
    <SettingsRow title={<span id="pointer-primary">Bouton principal</span>} description={<span id="pointer-primary-description">Le bouton qui sélectionne et ouvre.</span>}>
      <InputLock state={state} option="pointerLeftHanded" what="le bouton principal" busy={busy} run={run}/>
      <ToggleGroup type="single" variant="outline" size="sm" value={primaryButton} disabled={off('pointerLeftHanded')}
        aria-labelledby="pointer-primary" aria-describedby="pointer-primary-description"
        onValueChange={value => {
          if ((value === 'left' || value === 'right') && value !== primaryButton) set({leftHanded: value === 'right'});
        }}>
        {([['left', 'Gauche', MouseLeft], ['right', 'Droite', MouseRight]] as const).map(([value, label, Icon]) =>
          <ToggleGroupItem key={value} value={value}><Icon className={cn('size-4', primaryButton === value && 'text-primary')} aria-hidden="true"/>{label}</ToggleGroupItem>)}
      </ToggleGroup>
    </SettingsRow>
    <SliderRow id="pointer-speed" label="Vitesse du pointeur" lock={<InputLock state={state} option="pointerSpeed" what="la vitesse du pointeur" busy={busy} run={run}/>}
      valueText={value => value === 0 ? 'Vitesse normale' : `${Math.round(Math.abs(value) * 100)} pour cent vers ${value < 0 ? 'le plus lent' : 'le plus rapide'}`}
      min={-1} max={1} step={0.05} value={speed} disabled={off('pointerSpeed')}
      ends={['Lente', 'Rapide']} onChange={setSpeed} onCommit={value => set({speed: value})}/>
    <SettingsRow title={hasTouchpad ? 'Accélération du pointeur' : 'Accélération de la souris'} htmlFor="pointer-acceleration" whole
      description={hasTouchpad ? 'Le pointeur va plus loin quand vous déplacez la souris ou le doigt plus vite.' : 'Le pointeur va plus loin quand la souris bouge plus vite.'}>
      <InputLock state={state} option="pointerAcceleration" what="l’accélération" busy={busy} run={run}/>
      <Switch id="pointer-acceleration" checked={current.acceleration} disabled={off('pointerAcceleration')}
        onCheckedChange={value => set({acceleration: value})}/>
    </SettingsRow>
    <SettingsRow title={<span className="inline-flex min-h-8 items-center gap-1"><span id="pointer-scroll">Direction du défilement</span><InputLock state={state} option="naturalScroll" what="la direction du défilement" busy={busy} run={run}/></span>}/>
    <RadioGroup aria-labelledby="pointer-scroll" className="gap-0" value={current.naturalScroll ? 'natural' : 'traditional'} disabled={off('naturalScroll')}
      onValueChange={value => set({naturalScroll: value === 'natural'})}>
      <SettingsChoice id="scroll-traditional" value="traditional" title="Classique" description="Faire défiler fait descendre l’affichage."/>
      <SettingsChoice id="scroll-natural" value="natural" title="Naturel" description="Faire défiler déplace le contenu, comme sur un écran tactile."/>
    </RadioGroup>
    {hasTouchpad && touchpadOptions.map(([field, option, title, what]) =>
      <SettingsRow key={field} title={title} htmlFor={option} whole>
        <InputLock state={state} option={option} what={what} busy={busy} run={run}/>
        <Switch id={option} checked={current[field]} disabled={off(option)} onCheckedChange={value => set({[field]: value})}/>
      </SettingsRow>)}
  </SettingsSection>;
}
