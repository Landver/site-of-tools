// speed.corpberry.com: drives the vendored Cloudflare engine (cf-speedtest.js) against this server.
(() => {
  // Cloudflare's default sequence, capped at the server's MaxDown/MaxUp; the engine skips the larger
  // steps on slow links once a request takes over a second.
  const MEASUREMENTS = [
    { type: 'latency', numPackets: 2 },
    { type: 'download', bytes: 1e5, count: 1, bypassMinDuration: true },
    { type: 'latency', numPackets: 20 },
    { type: 'download', bytes: 1e5, count: 9 },
    { type: 'download', bytes: 1e6, count: 8 },
    { type: 'upload', bytes: 1e5, count: 8 },
    { type: 'upload', bytes: 1e6, count: 6 },
    { type: 'download', bytes: 1e7, count: 6 },
    { type: 'upload', bytes: 1e7, count: 4 },
    { type: 'download', bytes: 25e6, count: 4 },
    { type: 'upload', bytes: 25e6, count: 4 },
    { type: 'download', bytes: 5e7, count: 3 },
  ]

  // Above this the single Cloudflare-to-origin path, not the visitor's line, is the likely limit.
  const CEILING_BPS = 300e6

  const USE_CASES = [['streaming', 'Streaming'], ['gaming', 'Gaming'], ['rtc', 'Video calls']]

  const mbps = (bps) => (bps === undefined ? '—' : (bps / 1e6).toFixed(bps < 100e6 ? 1 : 0))
  const ms = (v) => (v === undefined ? '—' : Math.round(v))

  // Added latency under load, graded on Waveform's bufferbloat bands.
  function bloatGrade(added) {
    if (added === undefined) return ''
    return ['A+', 'A', 'B', 'C', 'D', 'F'].at([5, 30, 60, 200, 400].findIndex((limit) => added < limit))
  }

  // The engine's error names the HTTP status of the last refused transfer.
  function refusal(err) {
    if (/\b503\b/.test(err)) return "The speed test has used today's traffic budget. Try again tomorrow."
    if (/\b429\b/.test(err)) return 'The server is busy with other tests. Try again in a minute.'
    return err ? 'The transfers failed: ' + err : 'The test measured nothing. Try again.'
  }

  // Outside Alpine's state: a Proxy around the engine breaks its private fields.
  let engine = null

  document.addEventListener('alpine:init', () => {
    Alpine.data('speedtest', () => ({
      state: 'idle', // idle | running | paused | done | error
      phase: '',
      live: '',
      progress: 0,
      announce: '',
      error: '',
      r: {},
      verdicts: [],

      pause() {
        engine.pause()
        this.state = 'paused'
        this.announce = 'Paused: browsers throttle background tabs, so the numbers would be wrong. Run it again with this tab in front.'
      },

      async start() {
        let SpeedTest
        try {
          SpeedTest = (await import(this.$root.dataset.engine)).default
        } catch (e) {
          this.fail('The test engine did not load. Reload the page and try again.')
          return
        }
        Object.assign(this, { state: 'running', phase: '', live: '', progress: 0, error: '', r: {}, verdicts: [] })
        this.announce = 'Test started.'

        engine = new SpeedTest({
          autoStart: false,
          downloadApiUrl: '/__down',
          uploadApiUrl: '/__up',
          // Both default to Cloudflare's servers; nothing here leaves for anyone else.
          logAimApiUrl: null,
          logMeasurementApiUrl: null,
          measurements: MEASUREMENTS,
        })
        engine.onPhaseChange = ({ measurementId, measurement }) => {
          this.progress = Math.round((100 * measurementId) / MEASUREMENTS.length)
          if (this.phase !== measurement.type) {
            this.phase = measurement.type
            this.announce = 'Measuring ' + measurement.type
          }
        }
        engine.onResultsChange = () => {
          const res = engine.results
          if (this.phase === 'latency') this.live = ms(res.getUnloadedLatency()) + ' ms'
          else if (this.phase) this.live = mbps(this.phase === 'download' ? res.getDownloadBandwidth() : res.getUploadBandwidth()) + ' Mbps'
        }
        engine.onFinish = (res) => this.finish(res)
        // Most errors skip one request and the test goes on; a spent budget won't recover today.
        engine.onError = (e) => {
          this.error = String(e)
          if (/\b503\b/.test(this.error)) this.fail(refusal(this.error))
        }
        engine.play()
      },

      finish(res) {
        const s = res.getSummary()
        if (!(s.download > 0 && s.upload > 0)) {
          this.fail(refusal(this.error))
          return
        }
        const loaded = Math.max(s.downLoadedLatency ?? -Infinity, s.upLoadedLatency ?? -Infinity)
        const added = s.latency !== undefined && loaded > -Infinity ? Math.max(0, loaded - s.latency) : undefined
        const scores = res.getScores()
        this.r = {
          down: mbps(s.download),
          up: mbps(s.upload),
          ping: ms(s.latency),
          jitter: s.jitter === undefined ? '—' : s.jitter.toFixed(1),
          loaded: loaded > -Infinity ? ms(loaded) : '—',
          grade: bloatGrade(added),
          ceiling: s.download >= CEILING_BPS || s.upload >= CEILING_BPS,
        }
        this.verdicts = USE_CASES.filter(([k]) => scores[k]).map(([k, label]) => ({
          label,
          name: scores[k].classificationName,
          cls: ['badge-danger', 'badge-danger', 'badge-warn', 'badge-ok', 'badge-ok'][scores[k].classificationIdx],
        }))
        this.progress = 100
        this.state = 'done'
        this.announce = `Finished. Download ${this.r.down} Mbps, upload ${this.r.up} Mbps, latency ${this.r.ping} ms.`
      },

      fail(msg) {
        engine?.pause()
        this.error = msg
        this.state = 'error'
        this.announce = 'The test stopped: ' + msg
      },
    }))
  })
})()
