// SPDX-License-Identifier: Apache-2.0

export const TRAVEL_MOCK_BASE_URL = 'http://127.0.0.1:4020';

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

function parseJsonBody(init) {
  if (!init?.body) return {};
  try {
    const parsed = JSON.parse(String(init.body));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function sortByKey(items, keyFn) {
  return [...items].sort((a, b) => keyFn(a).localeCompare(keyFn(b)));
}

function createInitialFlights() {
  return new Map([
    ['SV101', { flightCode: 'SV101', origin: 'RUH', destination: 'JED', quotedFareHalalas: 85000, currency: 'SAR', availableSeats: 24 }],
    ['SV204', { flightCode: 'SV204', origin: 'RUH', destination: 'DMM', quotedFareHalalas: 64000, currency: 'SAR', availableSeats: 18 }],
    ['XY412', { flightCode: 'XY412', origin: 'JED', destination: 'MED', quotedFareHalalas: 52000, currency: 'SAR', availableSeats: 15 }],
  ]);
}

function handleTravelRoute(state, method, pathname, init) {
  if (method === 'GET' && pathname.startsWith('/flights/quotes/')) {
    const flightCode = decodeURIComponent(pathname.slice('/flights/quotes/'.length));
    const flight = state.flights.get(flightCode);
    return flight ? jsonRes({ ...flight }, 200) : jsonRes({ error: 'Flight not found', flightCode }, 404);
  }
  if (method === 'POST' && pathname === '/flights/holds') {
    const body = parseJsonBody(init);
    const flightCode = String(body.flightCode ?? 'SV101');
    const flight = state.flights.get(flightCode);
    if (flight && flight.availableSeats > 0) flight.availableSeats -= 1;
    state.seq += 1;
    const hold = {
      holdId: `hld_${state.seq}`,
      tripId: String(body.tripId ?? `trip_${state.seq}`),
      flightCode,
      quotedFareHalalas: Number(body.quotedFareHalalas ?? flight?.quotedFareHalalas ?? 85000),
      status: 'HELD',
    };
    state.holds.set(hold.holdId, hold);
    state.callLog.push('hold_flight');
    return jsonRes(hold, 201);
  }
  if (method === 'DELETE' && pathname.startsWith('/flights/holds/')) {
    const holdId = decodeURIComponent(pathname.slice('/flights/holds/'.length));
    const existing = state.holds.get(holdId);
    if (!existing) return jsonRes({ error: 'Flight hold not found', holdId }, 404);
    state.holds.delete(holdId);
    const flight = state.flights.get(existing.flightCode);
    if (flight) flight.availableSeats += 1;
    state.flightCancelCount += 1;
    state.callLog.push('cancel_flight');
    return jsonRes({ holdId, status: 'CANCELLED' }, 200);
  }
  if (method === 'POST' && pathname === '/hotels/reservations') {
    const body = parseJsonBody(init);
    state.seq += 1;
    const reservation = {
      reservationId: `res_${state.seq}`,
      tripId: String(body.tripId ?? `trip_${state.seq}`),
      hotelCode: String(body.hotelCode ?? 'RUH-KAFD-01'),
      nights: Number(body.nights ?? 2),
      totalSarHalalas: Number(body.totalSarHalalas ?? 190000),
      status: 'RESERVED',
    };
    state.hotels.set(reservation.reservationId, reservation);
    state.callLog.push('reserve_hotel');
    return jsonRes(reservation, 201);
  }
  if (method === 'DELETE' && pathname.startsWith('/hotels/reservations/')) {
    if (state.remainingHotelFailTimes > 0) {
      state.remainingHotelFailTimes -= 1;
      const detail = state.hotelFailRawPiiEcho ?? 'Upstream hotel cancellation outage';
      return jsonRes({ error: 'Upstream hotel cancellation failed', detail }, state.hotelFailStatus);
    }
    const reservationId = decodeURIComponent(pathname.slice('/hotels/reservations/'.length));
    if (!state.hotels.has(reservationId)) return jsonRes({ error: 'Reservation not found', reservationId }, 404);
    state.hotels.delete(reservationId);
    state.hotelCancelCount += 1;
    state.callLog.push('cancel_hotel');
    return jsonRes({ reservationId, status: 'CANCELLED' }, 200);
  }
  if (method === 'POST' && pathname === '/finance/expenses') {
    const body = parseJsonBody(init);
    state.seq += 1;
    const expense = {
      expenseId: `exp_${state.seq}`,
      tripId: String(body.tripId ?? `trip_${state.seq}`),
      totalSarHalalas: Number(body.totalSarHalalas ?? 275000),
      status: 'SUBMITTED',
    };
    state.expenses.set(expense.expenseId, expense);
    state.callLog.push('submit_expense');
    return jsonRes(expense, 201);
  }
  if (method === 'POST' && pathname.startsWith('/finance/expenses/') && pathname.endsWith('/void')) {
    const expenseId = decodeURIComponent(pathname.slice('/finance/expenses/'.length, -'/void'.length));
    if (!state.expenses.has(expenseId)) return jsonRes({ error: 'Expense claim not found', expenseId }, 404);
    state.expenses.delete(expenseId);
    state.expenseVoidCount += 1;
    state.callLog.push('void_expense');
    return jsonRes({ expenseId, status: 'VOIDED' }, 200);
  }
  return jsonRes({ error: `Unhandled route ${method} ${pathname}` }, 404);
}

export function createMockTravelBackend() {
  const state = {
    flights: createInitialFlights(),
    holds: new Map(),
    hotels: new Map(),
    expenses: new Map(),
    callLog: [],
    seq: 0,
    flightCancelCount: 0,
    hotelCancelCount: 0,
    expenseVoidCount: 0,
    remainingHotelFailTimes: 0,
    hotelFailStatus: 500,
    hotelFailRawPiiEcho: undefined,
  };

  return {
    baseUrl: TRAVEL_MOCK_BASE_URL,
    callLog: state.callLog,
    async fetch(input, init) {
      const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();
      return handleTravelRoute(state, method, new URL(rawUrl).pathname, init);
    },
    getRefundCounts() {
      return {
        flightCancelCount: state.flightCancelCount,
        hotelCancelCount: state.hotelCancelCount,
        expenseVoidCount: state.expenseVoidCount,
      };
    },
    setFlightFare(flightCode, halalas) {
      const existing = state.flights.get(flightCode);
      if (existing) {
        existing.quotedFareHalalas = halalas;
      } else {
        state.flights.set(flightCode, {
          flightCode,
          origin: 'RUH',
          destination: 'JED',
          quotedFareHalalas: halalas,
          currency: 'SAR',
          availableSeats: 10,
        });
      }
    },
    injectHotelCancelError(options) {
      state.hotelFailStatus = options?.status ?? 500;
      state.remainingHotelFailTimes = options?.failTimes ?? 1;
      state.hotelFailRawPiiEcho = options?.rawPiiEcho;
    },
    clearInjectedFaults() {
      state.remainingHotelFailTimes = 0;
      state.hotelFailStatus = 500;
      state.hotelFailRawPiiEcho = undefined;
    },
    getActiveState() {
      return {
        flights: sortByKey([...state.flights.values()].map((f) => ({ ...f })), (f) => f.flightCode),
        holds: sortByKey([...state.holds.values()], (h) => h.holdId),
        hotels: sortByKey([...state.hotels.values()], (h) => h.reservationId),
        expenses: sortByKey([...state.expenses.values()], (e) => e.expenseId),
      };
    },
  };
}
