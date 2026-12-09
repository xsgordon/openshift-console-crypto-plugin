// This file is parsed by the dynamic-plugin-sdk-webpack plugin.
// It defines the plugin's metadata and exposed modules.
// Must be a default export for the ConsoleRemotePlugin webpack plugin.

export default {
  name: 'crypto-dashboard',
  version: '0.1.0',
  displayName: 'Crypto Dashboard',
  description:
    'Cluster cryptographic posture dashboard — TLS versions, ML-KEM readiness, ML-DSA readiness.',
  exposedModules: {
    CryptoDashboardPage: './src/components/CryptoDashboardPage',
  },
  dependencies: {
    '@console/pluginAPI': '*',
  },
};
