import React from 'react';
import { MonitoredSite } from '../../types/soc';
import { ConnectWebsiteWizard } from '../onboarding/ConnectWebsiteWizard';

interface SettingsViewProps {
  sites?: MonitoredSite[];
  selectedSite?: MonitoredSite | null;
  onSiteUpdated?: (site: MonitoredSite) => void;
  onSiteCreated?: (site: MonitoredSite) => void;
  onSiteDeleted?: (siteId: number) => void;
  onOpenDatabaseSchema?: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  sites = [],
  selectedSite = null,
  onSiteUpdated = () => {},
  onSiteCreated = () => {},
  onSiteDeleted = () => {},
  onOpenDatabaseSchema = () => {}
}) => {
  return (
    <div className="space-y-5">
      <div>
        <h2 className="soc-section-heading text-slate-100">
          Website integration &amp; API key settings
        </h2>
        <p className="text-xs text-slate-300">
          Manage your integration key, metadata schema discovery, authorized demo testing, and deployment lifecycle.
        </p>
      </div>

      <ConnectWebsiteWizard
        sites={sites}
        selectedSite={selectedSite}
        onSiteUpdated={onSiteUpdated}
        onSiteCreated={onSiteCreated}
        onSiteDeleted={onSiteDeleted}
        onOpenDatabaseSchema={onOpenDatabaseSchema}
      />
    </div>
  );
};
