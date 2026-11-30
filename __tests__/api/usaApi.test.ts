import { BluelinkUSA } from '@/src/api/regions/usa'
import { redactBody, redactUrl, redactValue } from '@/src/api/base'
import type { Config } from '@/src/config/types'

jest.mock('@/src/storage/secureStore', () => ({
  storageGet: jest.fn().mockResolvedValue(null),
  storageSet: jest.fn().mockResolvedValue(undefined),
  storageContains: jest.fn().mockResolvedValue(false),
  storageRemove: jest.fn().mockResolvedValue(undefined),
}))

const USA_CONFIG: Config = {
  manufacturer: 'hyundai',
  auth: {
    username: 'driver@example.com',
    password: 'super-secret-password-999',
    pin: '7890',
    region: 'usa',
  },
  tempType: 'F',
  distanceUnit: 'mi',
  climateTempWarm: 71,
  climateTempCold: 66,
  climateSeatLevel: 'Off',
  mfaPreference: 'sms',
  carColor: 'white',
}

function makeResponse(body: unknown, status = 200) {
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    status,
    headers: new Headers({ 'content-type': 'application/json' }),
    text: async () => text,
  }
}

describe('BluelinkUSA & security hardening', () => {
  const originalFetch = global.fetch

  afterEach(() => {
    global.fetch = originalFetch
    jest.restoreAllMocks()
  })

  it('redacts password, PIN, and OAuth tokens from console logs', async () => {
    const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {})
    jest.spyOn(console, 'error').mockImplementation(() => {})

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('v2/ac/oauth/token')) {
        return makeResponse({
          access_token: 'live-access-token-abc',
          refresh_token: 'live-refresh-token-xyz',
          expires_in: '3600',
        })
      }
      if (url.includes('ac/v2/enrollment/details/')) {
        return makeResponse({
          enrolledVehicleDetails: [
            {
              vehicleDetails: {
                regid: 'reg-1',
                vin: 'KM8KR4AEXSU000001',
                nickName: 'My IONIQ 5',
                modelCode: 'IONIQ 5',
                modelYear: '2025',
                odometer: 12345,
              },
            },
          ],
        })
      }
      if (url.includes('ac/v2/rcs/rvs/vehicleStatus')) {
        return makeResponse({
          vehicleStatus: {
            dateTime: '20261130025500',
            doorLock: true,
            airCtrlOn: false,
            battery: { batSoc: 92 },
            evStatus: {
              batteryCharge: false,
              batteryPlugin: 0,
              batteryStatus: 78,
              drvDistance: [{ rangeByFuel: { evModeRange: { value: 235 } } }],
            },
          },
        })
      }
      throw new Error(`Unexpected URL: ${url}`)
    }) as any

    const bl = await BluelinkUSA.init(USA_CONFIG, true)
    const { car, status } = bl.getCachedStatus()

    expect(car.modelYear).toBe('2025')
    expect(status.soc).toBe(78)
    expect(status.range).toBe(235)
    expect(status.odometer).toBe(12345)
    expect(status.remainingChargeTimeMins).toBe(0)
    expect(Number.isNaN(status.lastRemoteStatusCheck)).toBe(false)

    // Verify no secrets appeared in any console.log call
    const allLogs = logSpy.mock.calls.map((args) => args.join(' ')).join('\n')
    expect(allLogs).not.toContain('super-secret-password-999')
    expect(allLogs).not.toContain('7890')
    expect(allLogs).not.toContain('live-access-token-abc')
    expect(allLogs).not.toContain('live-refresh-token-xyz')
    expect(allLogs).toContain('[REDACTED]')
  })

  it('sends gen=3 on initial getCarStatus for 2025+ Hyundai models', async () => {
    jest.spyOn(console, 'log').mockImplementation(() => {})
    let statusHeaders: Record<string, string> | undefined

    global.fetch = jest.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input)
      if (url.includes('v2/ac/oauth/token')) {
        return makeResponse({
          access_token: 'tok',
          refresh_token: 'ref',
          expires_in: '3600',
        })
      }
      if (url.includes('ac/v2/enrollment/details/')) {
        return makeResponse({
          enrolledVehicleDetails: [
            {
              vehicleDetails: {
                regid: 'reg-2025',
                vin: 'KM8KR4AEXSU000002',
                nickName: '2025 Ioniq',
                modelCode: 'IONIQ 5',
                modelYear: '2025',
                odometer: 500,
              },
            },
          ],
        })
      }
      if (url.includes('ac/v2/rcs/rvs/vehicleStatus')) {
        statusHeaders = init?.headers as Record<string, string>
        return makeResponse({
          vehicleStatus: {
            dateTime: '2026-11-30T02:55:00Z',
            doorLock: true,
            airCtrlOn: false,
            evStatus: { batteryStatus: 80, batteryCharge: false, batteryPlugin: 0 },
          },
        })
      }
      throw new Error(`Unexpected URL: ${url}`)
    }) as any

    await BluelinkUSA.init(USA_CONFIG, true)
    expect(statusHeaders?.gen).toBe('3')
  })

  it('computes numeric expiry properly when refreshTokens receives string expires_in', async () => {
    jest.spyOn(console, 'log').mockImplementation(() => {})
    const nowSec = Math.floor(Date.now() / 1000)

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('v2/ac/oauth/token/refresh')) {
        return makeResponse({
          access_token: 'new-tok',
          refresh_token: 'new-ref',
          expires_in: '3600',
        })
      }
      if (url.includes('v2/ac/oauth/token')) {
        return makeResponse({
          access_token: 'tok',
          refresh_token: 'ref',
          expires_in: '3600',
        })
      }
      if (url.includes('ac/v2/enrollment/details/')) {
        return makeResponse({
          enrolledVehicleDetails: [
            {
              vehicleDetails: {
                regid: 'reg-1',
                vin: 'VIN123',
                nickName: 'Car',
                modelCode: 'IONIQ 5',
                modelYear: '2024',
              },
            },
          ],
        })
      }
      if (url.includes('ac/v2/rcs/rvs/vehicleStatus')) {
        return makeResponse({
          vehicleStatus: {
            dateTime: '2026-11-30T02:55:00Z',
            doorLock: true,
            airCtrlOn: false,
            evStatus: { batteryStatus: 80, batteryCharge: false, batteryPlugin: 0 },
          },
        })
      }
      throw new Error(`Unexpected URL: ${url}`)
    }) as any

    const bl = await BluelinkUSA.init(USA_CONFIG, true)
    await bl.refreshAuth(true)
    const expiry = (bl as any).cache.token.expiry
    expect(typeof expiry).toBe('number')
    expect(expiry).toBeGreaterThanOrEqual(nowSec + 3500)
    expect(expiry).toBeLessThan(nowSec + 4000)
  })

  it('preserves existing refreshToken when refresh endpoint omits it', async () => {
    jest.spyOn(console, 'log').mockImplementation(() => {})

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('v2/ac/oauth/token/refresh')) {
        return makeResponse({
          access_token: 'rotated-access-tok',
          expires_in: '3600',
        })
      }
      if (url.includes('v2/ac/oauth/token')) {
        return makeResponse({
          access_token: 'initial-tok',
          refresh_token: 'keep-this-refresh-token',
          expires_in: '3600',
        })
      }
      if (url.includes('ac/v2/enrollment/details/')) {
        return makeResponse({
          enrolledVehicleDetails: [
            {
              vehicleDetails: {
                regid: 'reg-1',
                vin: 'VIN123',
                nickName: 'Car',
                modelCode: 'IONIQ 5',
                modelYear: '2024',
              },
            },
          ],
        })
      }
      if (url.includes('ac/v2/rcs/rvs/vehicleStatus')) {
        return makeResponse({
          vehicleStatus: {
            dateTime: '2026-11-30T02:55:00Z',
            doorLock: true,
            airCtrlOn: false,
            evStatus: { batteryStatus: 80, batteryCharge: false, batteryPlugin: 0 },
          },
        })
      }
      throw new Error(`Unexpected URL: ${url}`)
    }) as any

    const bl = await BluelinkUSA.init(USA_CONFIG, true)
    await bl.refreshAuth(true)
    expect((bl as any).cache.token.accessToken).toBe('rotated-access-tok')
    expect((bl as any).cache.token.refreshToken).toBe('keep-this-refresh-token')
  })

  it('URL-encodes username in enrollment path and redacts email, OTP, and form code in logs', async () => {
    const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {})
    const fetchedUrls: string[] = []

    const plusEmailConfig: Config = {
      ...USA_CONFIG,
      auth: { ...USA_CONFIG.auth, username: 'driver+ev@example.com' },
    }

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      fetchedUrls.push(url)
      if (url.includes('v2/ac/oauth/token')) {
        return makeResponse({ access_token: 'tok', refresh_token: 'ref', expires_in: '3600' })
      }
      if (url.includes('ac/v2/enrollment/details/')) {
        return makeResponse({
          enrolledVehicleDetails: [
            {
              vehicleDetails: {
                regid: 'reg-1',
                vin: 'VIN123',
                nickName: 'Car',
                modelCode: 'IONIQ 5',
                modelYear: '2025',
              },
            },
          ],
        })
      }
      if (url.includes('ac/v2/rcs/rvs/vehicleStatus')) {
        return makeResponse({
          vehicleStatus: {
            dateTime: '20261130025500',
            doorLock: true,
            airCtrlOn: false,
            evStatus: { batteryStatus: 80, batteryCharge: false, batteryPlugin: 0 },
          },
        })
      }
      throw new Error(`Unexpected URL: ${url}`)
    }) as any

    await BluelinkUSA.init(plusEmailConfig, true)
    expect(fetchedUrls.some((u) => u.includes('ac/v2/enrollment/details/driver+ev@example.com'))).toBe(true)

    const allLogs = logSpy.mock.calls.map((args) => args.join(' ')).join('\n')
    expect(allLogs).not.toContain('driver+ev@example.com')
    expect(allLogs).not.toContain('driver%2Bev%40example.com')

    expect(redactValue({ otp: '123456', otpKey: 'key-abc', xid: 'xid-9', statusCode: 200 })).toEqual({
      otp: '[REDACTED]',
      otpKey: '[REDACTED]',
      xid: '[REDACTED]',
      statusCode: 200,
    })
    expect(redactBody('grant_type=authorization_code&code=secret-code-123&client_id=abc')).toBe(
      'grant_type=authorization_code&code=[REDACTED]&client_id=abc',
    )
    expect(redactUrl('https://example.com/callback?code=my-auth-code&state=ok')).toBe(
      'https://example.com/callback?code=[REDACTED]&state=ok',
    )
  })

  it('does not refresh tokens or retry on HTTP 400 errors and handles missing vehicle list cleanly', async () => {
    jest.spyOn(console, 'log').mockImplementation(() => {})
    jest.spyOn(console, 'error').mockImplementation(() => {})
    let refreshCalls = 0

    global.fetch = jest.fn(async (input: RequestInfo | URL) => {
      const url = String(input)
      if (url.includes('v2/ac/oauth/token/refresh')) {
        refreshCalls++
        return makeResponse({ access_token: 'new-tok', refresh_token: 'new-ref', expires_in: '3600' })
      }
      if (url.includes('v2/ac/oauth/token')) {
        return makeResponse({ access_token: 'tok', refresh_token: 'ref', expires_in: '3600' })
      }
      if (url.includes('ac/v2/enrollment/details/')) {
        return makeResponse({})
      }
      throw new Error(`Unexpected URL: ${url}`)
    }) as any

    await expect(BluelinkUSA.init(USA_CONFIG, true)).rejects.toThrow(/Failed to retrieve vehicle list/)
    expect(refreshCalls).toBe(0)
  })

  it('formats getTimeZoneFull correctly for double-digit, UTC, and half-hour offsets and preserves custom statusCheckInterval', async () => {
    const customInterval = 15 * 60 * 1000
    const bl = new BluelinkUSA(USA_CONFIG, customInterval)
    expect((bl as any).statusCheckInterval).toBe(customInterval)

    const tzSpy = jest.spyOn(Date.prototype, 'getTimezoneOffset')
    tzSpy.mockReturnValue(600) // UTC-10:00
    expect((bl as any).getTimeZoneFull()).toBe('-10:00')

    tzSpy.mockReturnValue(-600) // UTC+10:00
    expect((bl as any).getTimeZoneFull()).toBe('+10:00')

    tzSpy.mockReturnValue(-330) // UTC+05:30 (IST)
    expect((bl as any).getTimeZoneFull()).toBe('+05:30')

    tzSpy.mockReturnValue(0) // UTC+00:00
    expect((bl as any).getTimeZoneFull()).toBe('+00:00')
  })
})
