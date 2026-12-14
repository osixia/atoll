import { useState, type ComponentProps } from 'react';
import { Eye, EyeOff } from 'lucide-react';
import { Hint } from '@/components/hint';
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from '@/components/ui/input-group';

// Password field with a button to show or hide what was typed, from the
// native input group of shadcn/ui. Every password field of the application
// uses it, codes included: the button says « Afficher » or « Masquer »
// alone, the field telling what it holds (AGENTS.md, never « mot de passe »
// for a code). Shown or not, it stays a secret for the screen reader
// (data-secret): never said, nor what is typed in it.
export function PasswordInput({className, ...props}: Omit<ComponentProps<'input'>, 'type'>) {
  const [visible, setVisible] = useState(false);
  const label = visible ? 'Masquer' : 'Afficher';
  return <InputGroup className={className} data-disabled={props.disabled ? true : undefined}>
    <InputGroupInput type={visible ? 'text' : 'password'} data-secret="" autoComplete="off" spellCheck={false} {...props}/>
    <InputGroupAddon align="inline-end">
      <Hint label={label}>
        <InputGroupButton size="icon-xs" aria-label={label} aria-pressed={visible} disabled={props.disabled} onClick={() => setVisible(v => !v)}>
          {visible ? <EyeOff/> : <Eye/>}
        </InputGroupButton>
      </Hint>
    </InputGroupAddon>
  </InputGroup>;
}
