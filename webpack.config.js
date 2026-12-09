/**
 * Webpack config for the crypto-dashboard dynamic console plugin.
 *
 * Mirrors the upstream openshift/console dynamic-demo-plugin configuration:
 *  - `context` is `src/`, so `consolePlugin.exposedModules` paths in
 *    package.json are relative to `src/`.
 *  - CSS is handled natively via webpack's `experiments.css` (no loaders).
 *  - `entry` is empty; the ConsoleRemotePlugin generates Module Federation
 *    entries from the exposed modules declared in package.json.
 *  - React / PatternFly / i18n etc. are NOT bundled — they are shared with
 *    the console host at runtime via Module Federation (`@console/pluginAPI`).
 */

import { resolve } from 'path';
import { ConsoleRemotePlugin } from '@openshift-console/dynamic-plugin-sdk-webpack';

const config = {
  mode: 'development',
  context: resolve(import.meta.dirname, 'src'),
  entry: {},
  experiments: {
    css: true,
  },
  output: {
    path: resolve(import.meta.dirname, 'dist'),
    filename: '[name]-bundle.js',
    chunkFilename: '[name]-chunk.js',
  },
  resolve: {
    extensions: ['.ts', '.tsx', '.js'],
    alias: {
      '@': resolve(import.meta.dirname, 'src'),
    },
  },
  module: {
    rules: [
      {
        test: /\.(js|tsx?)$/,
        exclude: /node_modules/,
        use: [
          {
            loader: 'ts-loader',
            options: {
              configFile: resolve(import.meta.dirname, 'tsconfig.json'),
            },
          },
        ],
        type: 'javascript/auto',
      },
      {
        test: /\.css$/,
        type: 'css',
      },
      {
        test: /\.(png|jpg|jpeg|gif|svg|woff2?|ttf|eot|otf)(\?.*$|$)/,
        loader: 'file-loader',
        options: {
          name: 'assets/[name].[ext]',
        },
      },
    ],
  },
  plugins: [new ConsoleRemotePlugin()],
  devtool: 'source-map',
  optimization: {
    chunkIds: 'named',
    minimize: false,
  },
};

if (process.env.NODE_ENV === 'production') {
  config.mode = 'production';
  config.output.filename = '[name]-bundle-[hash].min.js';
  config.output.chunkFilename = '[name]-chunk-[chunkhash].min.js';
  config.optimization.chunkIds = 'deterministic';
  config.optimization.minimize = true;
}

export default config;
