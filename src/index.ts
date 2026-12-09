/**
 * Plugin entry point.
 *
 * This file is NOT used as the webpack entry — the console SDK's webpack
 * plugin handles entry point generation from console-extensions.json and
 * plugin-metadata.ts. This file exists as a conventional root module for
 * any shared setup or future plugin lifecycle hooks.
 */

// Nothing to export — the plugin SDK generates the federated module
// entry from the exposed modules declared in plugin-metadata.ts.
