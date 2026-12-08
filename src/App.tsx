import React from 'react';
import { TunnelProvider, useTunnel } from './context/TunnelContext';
import { Navigation } from './components/Navigation';
import { DashboardTab } from './components/Dashboard/DashboardTab';
import { ConfigsTab } from './components/Configs/ConfigsTab';
import { ScannerTab } from './components/Scanner/ScannerTab';
import { InjectorTab } from './components/Injector/InjectorTab';
import { LogsTab } from './components/Logs/LogsTab';

const MainLayout: React.FC = () => {
  const { activeTab } = useTunnel();

  return (
    <div className="flex h-screen w-screen bg-[#09090B] text-zinc-100 select-none overflow-hidden antialiased">
      {/* Left Sidebar */}
      <Navigation />

      {/* Main Content Area */}
      <main className="flex-1 flex flex-col overflow-hidden bg-[#09090B]">
        {activeTab === 'dashboard' && <DashboardTab />}
        {activeTab === 'configs' && <ConfigsTab />}
        {activeTab === 'scanner' && <ScannerTab />}
        {activeTab === 'injector' && <InjectorTab />}
        {activeTab === 'logs' && <LogsTab />}
      </main>
    </div>
  );
};

export default function App() {
  return (
    <TunnelProvider>
      <MainLayout />
    </TunnelProvider>
  );
}
