import {existsSync, readdirSync, readFileSync} from 'node:fs';
import {join} from 'node:path';
import {defineConfig, type Plugin} from 'vite';

// The built page is committed and embedded in the binary (internal/webui), so
// building sec needs no Node. `make ui` runs this.
export default defineConfig({
  plugins: [licenses()],
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
    // Everything is served by sec itself: no data: URLs, no module preload script.
    assetsInlineLimit: 0,
    modulePreload: false,
    chunkSizeWarningLimit: 2000,
    rolldownOptions: {
      // Fixed names and one script: the built files are committed, and sec tells
      // browsers not to cache them.
      output: {
        entryFileNames: 'assets/[name].js',
        assetFileNames: 'assets/[name][extname]',
        codeSplitting: false,
      },
      onwarn(warning, warn) {
        // 'use client' marks, which mean nothing outside a server framework.
        if (warning.code !== 'MODULE_LEVEL_DIRECTIVE') {
          warn(warning);
        }
      },
    },
  },
});

// Writes licenses.txt: the license of every package and font in the page.
function licenses(): Plugin {
  return {
    name: 'licenses',
    generateBundle() {
      const roots = new Set<string>();
      for (const id of this.getModuleIds()) {
        const m = id.match(/^\0?(.*\/node_modules\/((?:@[^/]+\/)?[^/]+))\//);
        if (m && existsSync(join(m[1]!, 'package.json'))) {
          roots.add(m[1]!);
        }
      }
      const parts: string[] = [];
      for (const root of [...roots].sort()) {
        const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
        const texts = readdirSync(root)
          .filter(f => /^(licen[cs]e|notice)/i.test(f))
          .map(f => join(root, f));
        const fonts = join(root, 'fonts');
        if (existsSync(fonts)) {
          texts.push(...readdirSync(fonts).filter(f => f.endsWith('LICENSE.txt')).sort().map(f => join(fonts, f)));
        }
        parts.push(
          `${pkg.name} (${pkg.license})\n${'='.repeat(72)}\n` +
            (texts.map(f => readFileSync(f, 'utf8').trim()).join('\n\n') || `Copyright ${pkg.author?.name ?? pkg.author ?? pkg.name}`),
        );
      }
      this.emitFile({type: 'asset', fileName: 'licenses.txt', source: parts.join('\n\n\n') + '\n'});
    },
  };
}
