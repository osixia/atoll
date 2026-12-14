import { useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import type { Panel } from '@/bridge';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { playPageMotion } from '@/lib/page-motion';

export interface PageTab { panel: Panel; label: string }

// The tabs of a page, each its own panel, as those of an islet and the
// advanced settings: in pills, the pill of the tab shown sliding to the next
// one under its name, its content coming from the side of its tab. Inactive
// tabs stay unmounted: nothing of theirs runs in the background.
export function PageTabs({tabs: views, panel, navigate, label, header, style, children}: {
  tabs: PageTab[]; panel: Panel; navigate(panel: Panel): void; label: string;
  header?: ReactNode; style?: CSSProperties; children: ReactNode;
}) {
  const tabs = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const shown = useRef(panel);
  const [pill, setPill] = useState<CSSProperties | null>(null);
  const [sliding, setSliding] = useState(false);
  useLayoutEffect(() => {
    const element = list.current;
    if (!element) return;
    const place = () => {
      const active = element.querySelector<HTMLElement>('[data-state="active"]');
      if (active) setPill({left: active.offsetLeft, top: active.offsetTop, width: active.offsetWidth, height: active.offsetHeight});
    };
    place();
    const resize = new ResizeObserver(place);
    resize.observe(element);
    return () => resize.disconnect();
  }, [panel]);
  useLayoutEffect(() => {
    const from = views.findIndex(view => view.panel === shown.current);
    const to = views.findIndex(view => view.panel === panel);
    shown.current = panel;
    if (from < 0 || to < 0 || from === to) return;
    setSliding(true);
    playPageMotion(tabs.current?.querySelector('[data-slot="tabs-content"][data-state="active"]'), to > from ? 'forward' : 'back');
  }, [panel]);
  return <Tabs ref={tabs} value={panel} onValueChange={value => navigate(value as Panel)} className="gap-6" style={style}>
    {header}
    <TabsList ref={list} aria-label={label} className="relative h-9 max-w-full">
      {pill && <span aria-hidden style={pill} className={`absolute rounded-md border border-transparent bg-background shadow-sm dark:border-input dark:bg-input/30 ${sliding ? 'transition-[left,width] duration-200 ease-[cubic-bezier(0.2,0,0,1)] motion-reduce:transition-none' : ''}`}/>}
      {views.map(view => <TabsTrigger key={view.panel} value={view.panel} className="px-3.5 data-[state=active]:bg-transparent group-data-[variant=default]/tabs-list:data-[state=active]:shadow-none dark:data-[state=active]:border-transparent dark:data-[state=active]:bg-transparent">{view.label}</TabsTrigger>)}
    </TabsList>
    {views.map(view => <TabsContent key={view.panel} value={view.panel} className="grid gap-8">
      {panel === view.panel && children}
    </TabsContent>)}
  </Tabs>;
}
