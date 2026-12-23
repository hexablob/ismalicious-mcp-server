import { defineConfig } from 'tsup'

export default defineConfig({
  entry: ['src/index.ts', 'src/server.ts', 'src/streamable-http.ts'],
  format: ['esm'],
  dts: true,
  clean: true,
  // The published bundle is readable as it is; a map would ship `src` twice.
  sourcemap: false,
  minify: false,
  treeshake: true,
  splitting: false,
  target: 'es2022',
  // The CLI entry is executable; ship the shebang.
  banner: { js: '#!/usr/bin/env node' },
})
