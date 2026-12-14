import { Building2 } from 'lucide-react';
import type { Organization } from '@/bridge';
import { cn } from '@/lib/utils';

// The logo of the organisation that manages the station, from its policy, in
// an image element, where an SVG runs no script; a building without logo.
export function OrganizationLogo({organization, className}: {organization: Organization; className?: string}) {
  if (!organization.logo) return <Building2 className={cn('shrink-0 text-muted-foreground', className)} aria-hidden="true"/>;
  return <img src={organization.logo} alt="" className={cn('shrink-0 object-contain', className)}/>;
}
