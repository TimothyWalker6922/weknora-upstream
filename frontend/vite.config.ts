import { fileURLToPath, URL } from 'node:url'
import { resolve, dirname } from 'node:path'
import { existsSync, readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { execSync } from 'node:child_process'
import { workspaceMessages } from './scripts/workspace-messages.mjs'
import { copyPdfJsWasm } from './scripts/copy-pdfjs-wasm.mjs'
import { createRequire } from 'node:module'
import { defineConfig, type Plugin } from 'vite'
import vue from '@vitejs/plugin-vue'
import vueJsx from '@vitejs/plugin-vue-jsx'

const __dirname = dirname(fileURLToPath(import.meta.url))
const require = createRequire(import.meta.url)

const pkg = require('./package.json') as { version?: string }
const FRONTEND_VERSION = pkg.version ?? 'unknown'

function resolveFrontendCommit(): string {
  const fromEnv = process.env.VITE_FRONTEND_COMMIT || process.env.GITHUB_SHA
  if (fromEnv) {
    return fromEnv.slice(0, 7)
  }
  try {
    return execSync('git rev-parse --short HEAD', { stdio: ['ignore', 'pipe', 'ignore'] })
      .toString()
      .trim()
  } catch {
    return 'unknown'
  }
}

const FRONTEND_COMMIT = resolveFrontendCommit()

/** Dev parity with nginx: serve embed.html for /embed/:channelId (not the main SPA). */
function embedHtmlDevFallback(): Plugin {
  return {
    name: 'embed-html-dev-fallback',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        const raw = req.url ?? ''
        const qIdx = raw.indexOf('?')
        const path = qIdx >= 0 ? raw.slice(0, qIdx) : raw
        const qs = qIdx >= 0 ? raw.slice(qIdx) : ''
        if (path.startsWith('/embed/') && path !== '/embed.html' && !path.includes('.')) {
          req.url = `/embed.html${qs}`
        }
        next()
      })
    },
  }
}
const DEV_PROXY_TARGET =
  process.env.VITE_DEV_PROXY_TARGET ||
  process.env.FRONTEND_BACKEND_URL ||
  'http://localhost:8080'

function resolveVueOfficePptxEntry(): string {
  try {
    const pkgDir = dirname(require.resolve('@vue-office/pptx/package.json'))
    const candidates = [
      // Use ESM so setup hooks and render helpers share the application's Vue
      // runtime. The UMD entry's require('vue') can produce a second runtime in
      // Vite's dev optimizer, leaving template refs null and PPTX previews blank.
      resolve(pkgDir, 'lib/v3/vue-office-pptx.mjs'),
      resolve(pkgDir, 'lib/v3/index.js'),
      resolve(pkgDir, 'lib/index.js'),
    ]
    const matched = candidates.find((candidate) => existsSync(candidate))
    return matched ?? '@vue-office/pptx'
  } catch {
    return '@vue-office/pptx'
  }
}

function pdfJsWasmAssets(): Plugin {
  let wasmSource = ''
  let wasmOutput = ''
  return {
    name: 'pdfjs-wasm-assets',
    apply: 'build',
    configResolved(config) {
      const pdfjsBuild = require.resolve('pdfjs-dist/legacy/build/pdf.mjs')
      wasmSource = resolve(dirname(pdfjsBuild), '../../wasm')
      wasmOutput = resolve(config.root, config.build.outDir, 'pdfjs', 'wasm')
    },
    closeBundle() {
      copyPdfJsWasm(wasmSource, wasmOutput)
    },
  }
}

export default defineConfig({
  base: process.env.VITE_BASE_PATH || '/',
  define: {
    __FRONTEND_VERSION__: JSON.stringify(FRONTEND_VERSION),
    __FRONTEND_COMMIT__: JSON.stringify(FRONTEND_COMMIT),
  },
  build: {
    // Build the workspace SPA only. The external widget has its own host and entry.
    copyPublicDir: false,
    assetsInlineLimit: 0,
    modulePreload: {
      resolveDependencies(_filename, deps, { hostId }) {
        // Embed iframe bootstraps with token exchange only; defer heavy chat chunks.
        if (hostId?.includes('embed')) {
          return deps.filter((dep) => !(
            dep.includes('vendor-mermaid')
            || dep.includes('vendor-highlight')
            || dep.includes('vendor-markdown')
            || dep.includes('vendor-tdesign')
            || dep.includes('botmsg')
            || dep.includes('usermsg')
            || dep.includes('EmbedBotMessage')
            || dep.includes('EmbedUserMessage')
            || dep.includes('AgentStreamDisplay')
            || dep.includes('EmbedChatCore')
            || dep.includes('vendor-markdown')
            || dep.includes('fonts-')
          ))
        }
        return deps
      },
    },
    rollupOptions: {
      input: {
        main: resolve(__dirname, 'index.html'),
      },
      output: {
        manualChunks(id) {
          if (!id.includes('node_modules')) return
          if (id.includes('mermaid') || id.includes('/dagre') || id.includes('cytoscape')) {
            return 'vendor-mermaid'
          }
          if (id.includes('marked') || id.includes('katex')) {
            return 'vendor-markdown'
          }
          if (id.includes('highlight.js')) {
            return 'vendor-highlight'
          }
        },
      },
    },
  },
  plugins: [
    {
      // Only the reviewed TDesign measurement helper in this offline build.
      // Never parse or assign arbitrary style text from an input or document.
      name: 'workspace-textarea-measurement',
      apply: (_config, env) => env.command === 'build' && env.mode === 'hb-workspace',
      enforce: 'pre',
      transform(code, id) {
        if (!id.endsWith('/tdesign-vue-next/es/textarea/textarea.mjs')) return
        const statement = 'hiddenTextarea.setAttribute("style", "".concat(sizingStyle, ";").concat(TEXTAREA_STYLE));'
        if (createHash('sha256').update(code).digest('hex') !==
            'a803906ef2ca842ac89d13232330a995d07a8418f5cf350fb38d3b8ca9f0f867' ||
            code.split(statement).length !== 2) throw new Error('Unexpected textarea measurement source')
        return code.replace(statement, `
          const measurement = window.getComputedStyle(targetElement)
          for (const property of ['padding-top','padding-bottom','padding-left','padding-right',
            'font-family','font-weight','font-size','font-variant','text-rendering','text-transform',
            'width','text-indent','border-width','box-sizing','line-height','letter-spacing']) {
            hiddenTextarea.style.setProperty(property, measurement.getPropertyValue(property))
          }
          for (const [property, value] of Object.entries({
            'min-height':'0','max-height':'none',height:'0',visibility:'hidden',overflow:'hidden',
            position:'absolute','z-index':'-1000',top:'0',right:'0',
          })) hiddenTextarea.style.setProperty(property, value, 'important')
        `)
      },
    },
    {
      name: 'workspace-language-source',
      apply: (_config, env) => env.command === 'build' && env.mode === 'hb-workspace',
      enforce: 'pre',
      load(id) {
        if (id === resolve(__dirname, 'src/i18n/locales/zh-CN.ts')) {
          return 'export default ' + JSON.stringify(workspaceMessages())
        }
      },
    },
    {
      name: 'workspace-runtime-config',
      apply: 'build',
      buildStart() {
        this.emitFile({type: 'asset', fileName: 'config.js',
          source: readFileSync(resolve(__dirname, 'public/config.js'))})
      },
    },
    {
      name: 'offline-svg-symbols',
      transformIndexHtml(html) {
        // Read only the reviewed local SVG data, never execute the wrapper.
        const raw = readFileSync(resolve(__dirname, 'scripts/offline-symbols.source.js'))
        if (createHash('sha256').update(raw).digest('hex') !==
            '99a963d7a1f8bb7d8253bc77cc6fa1ab51bfd3f403029b150fdbb778f5ca22bb') {
          throw new Error('Unreviewed local symbol source')
        }
        const symbols = raw.toString('utf8').match(/<symbol [^>]*>.*?<\/symbol>/g)
          ?.filter(symbol => !symbol.includes('id="t-icon-logo-tencent'))
          .join('')
        if (!symbols) throw new Error('Missing local symbol set')
        return html.replace('<body>', () =>
          '<body><div hidden><svg xmlns="http://www.w3.org/2000/svg" width="0" height="0" aria-hidden="true">' +
          symbols + '</svg></div>')
      },
    },
    vue(),
    vueJsx(),
    embedHtmlDevFallback(),
    pdfJsWasmAssets(),
  ],
  resolve: {
    dedupe: ['vue', 'vue-demi'],
    alias: {
      '@/assets/img/weknora.png': resolve(__dirname, 'src/assets/img/hb-wordmark.svg'),
      '@': fileURLToPath(new URL('./src', import.meta.url)),
      '@vue-office/pptx': resolveVueOfficePptxEntry(),
    },
  },
  server: {
    port: 5173,
    host: true,
    // 代理配置，用于开发环境
    proxy: {
      '/mcp/': {
        target: DEV_PROXY_TARGET,
        changeOrigin: true,
        secure: false,
        // Streamable HTTP may keep an SSE response open for long-running tools.
        timeout: 3_600_000,
        proxyTimeout: 3_600_000,
      },
      '/api': {
        target: DEV_PROXY_TARGET,
        changeOrigin: true,
        secure: false,
        // 沙箱终端等 WebSocket 升级请求也走 /api，必须开启 WS 转发，
        // 否则浏览器侧握手失败、前端表现为"一直正在连接"。
        ws: true,
        // Cube fork snapshots pause a live MicroVM; 30s axios/proxy defaults
        // abort the POST and the backend then 500s on a canceled persist.
        timeout: 180_000,
        proxyTimeout: 180_000,
      },
      '/files': {
        target: DEV_PROXY_TARGET,
        changeOrigin: true,
        secure: false,
      }
    }
  },
  // `vite preview` 用生产构建产物(dist)本地起服务，是最接近 release 镜像的环境：
  // 同样的压缩 / 拆包 / CSS 加载顺序，可提前暴露只在生产构建出现的问题
  // （如主题变量被打包顺序覆盖）。用法：npm run build && npm run preview
  preview: {
    port: 4173,
    host: true,
    proxy: {
      '/mcp/': {
        target: DEV_PROXY_TARGET,
        changeOrigin: true,
        secure: false,
        timeout: 3_600_000,
        proxyTimeout: 3_600_000,
      },
      '/api': {
        target: DEV_PROXY_TARGET,
        changeOrigin: true,
        secure: false,
        ws: true,
        timeout: 180_000,
        proxyTimeout: 180_000,
      },
      '/files': {
        target: DEV_PROXY_TARGET,
        changeOrigin: true,
        secure: false,
      }
    }
  }
})
