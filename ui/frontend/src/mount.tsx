import './wails';
import type { ComponentType } from 'react';
import { createRoot } from 'react-dom/client';
import { isBar } from './bridge';
import { TooltipProvider } from './components/ui/tooltip';
import { PageGuard } from './components/page-guard';
// Inter, bundled with the application: the interface loads nothing from the network.
import '@fontsource-variable/inter/opsz.css';
import './styles.css';
// The styles of the toasts, bundled: Sonner no longer injects them (build.mjs).
import 'sonner/dist/styles.css';
import { hiddenPage } from './lib/page-visibility';
import { followSvgZoom } from './lib/svg-zoom';

// The interface window starts hidden and shows its first frame when a bar
// opens it: the page stays blank until that view is drawn (see App).
if (!isBar) { document.documentElement.classList.add(...hiddenPage); document.documentElement.setAttribute('data-waves-out', ''); }

// The windows of the bars, veils and placeholders are frameless: Wails gives
// them resize edges of its own, whose cursor shows at their border. The
// labwc rules size them, never the user, so the edges stay off. Their window
// stays resizable for GTK, which would otherwise raise its height to 200
// pixels (DisableResize).
// Wails 3 keeps this in its private runtime, not window.wails.flags. Force
// only its page-side edge handler off, including later startup updates;
// leave GTK resizable so the compositor can keep the bar below 200 pixels.
const internal = (window as unknown as {_wails?: {setResizable?: (value: boolean) => void}})._wails;
if (isBar && internal?.setResizable) {
  const setResizable = internal.setResizable;
  Object.defineProperty(internal, 'setResizable', {value: () => setResizable(false)});
  setResizable(false);
}

// The moves inside the drawings, right under the zoom of the screen.
followSvgZoom();

export function mount(Page: ComponentType) {
  createRoot(document.getElementById('root')!).render(<TooltipProvider><PageGuard><Page/></PageGuard></TooltipProvider>);
}
