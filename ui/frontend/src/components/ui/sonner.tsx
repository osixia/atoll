import {
  CircleCheckIcon,
  InfoIcon,
  Loader2Icon,
  OctagonXIcon,
  TriangleAlertIcon,
} from "lucide-react"
import { Toaster as Sonner, type ToasterProps } from "sonner"

// The theme comes from the interface, which knows it (no next-themes).
const Toaster = ({ theme = "system", ...props }: ToasterProps) => {
  return (
    <div className="contents" onClick={(event) => {
      const target = event.target;
      if (!(target instanceof Element) || target.closest('button, a, input, select, textarea') || window.getSelection()?.toString()) return;
      // Use Sonner's own dismiss control so its callbacks and animation run.
      target.closest('[data-sonner-toast]')?.querySelector<HTMLButtonElement>('[data-close-button]')?.click();
    }}>
    <Sonner
      theme={theme as ToasterProps["theme"]}
      className="toaster group"
      icons={{
        success: <CircleCheckIcon className="size-4" />,
        info: <InfoIcon className="size-4" />,
        warning: <TriangleAlertIcon className="size-4" />,
        error: <OctagonXIcon className="size-4" />,
        loading: <Loader2Icon className="size-4 animate-spin" />,
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--error-bg": "#dc2626",
          "--error-border": "#dc2626",
          "--error-text": "#ffffff",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      {...props}
    />
    </div>
  )
}

export { Toaster }
