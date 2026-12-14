import '../wails';
import { createRoot } from 'react-dom/client';
import { TooltipProvider } from '@/components/ui/tooltip';
import { BuilderApp } from './app';
import '@fontsource-variable/inter/opsz.css';
import '../styles.css';

// The theme of this computer: this tool has no settings of its own.
const dark = window.matchMedia('(prefers-color-scheme: dark)');
const applyTheme = () => document.documentElement.classList.toggle('dark', dark.matches);
applyTheme();
dark.addEventListener('change', applyTheme);

createRoot(document.getElementById('root')!).render(<TooltipProvider><BuilderApp/></TooltipProvider>);
