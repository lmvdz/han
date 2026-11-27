import { token } from './store.mjs';

const reconcileAfter = 15 * 60_000;
const retryAfter = 60_000;
const reservationLifetime = 23 * 60 * 60_000; // Before Stripe can discard an idempotency key.

export class Conflict extends Error { status = 409; }

export function lifecycle(store, stripe, boxes, report = console.error, maxBoxes = Infinity) {
  const { get, run } = store;
  const accountById = (id) => get('SELECT * FROM accounts WHERE id=?', id);
  let syncing = false, creating = false, powering = false;
  const checkingOut = new Set();

  async function checkout(account) {
    if (checkingOut.has(account.id)) throw new Conflict('Checkout is already opening.');
    checkingOut.add(account.id);
    try {
      if (!account.customer) {
        const customer = await stripe.createCustomer(account);
        run('UPDATE accounts SET customer=? WHERE id=?', customer, account.id);
        account = accountById(account.id);
      }
      const state = await stripe.state(account.customer);
      if (state.paid || state.subscribed) throw new Conflict('Manage your existing subscription in Billing.');
      if (account.checkout_session) {
        const session = await stripe.getCheckout(account.checkout_session);
        if (session.status === 'open' && session.url) return session.url;
        if (session.status === 'complete' && Date.now() - account.checkout_since < reservationLifetime) {
          throw new Conflict('Checkout completed. Wait for Stripe to update your subscription, or open Billing.');
        }
        run('UPDATE accounts SET checkout_key=NULL, checkout_session=NULL, checkout_since=NULL WHERE id=?', account.id);
        account = accountById(account.id);
      }
      if (account.checkout_key && Date.now() - account.checkout_since >= reservationLifetime) {
        throw new Conflict('Checkout could not be confirmed. Contact support before paying again.');
      }
      if (!account.checkout_key) {
        run('UPDATE accounts SET checkout_key=?, checkout_since=? WHERE id=?', token(), Date.now(), account.id);
        account = accountById(account.id);
      }
      const session = await stripe.checkout(account);
      run('UPDATE accounts SET checkout_session=? WHERE id=?', session.id, account.id);
      if (session.status !== 'open' || !session.url) throw new Conflict('Checkout is not open. Check Billing.');
      return session.url;
    } finally {
      checkingOut.delete(account.id);
    }
  }

  function webhook(event) {
    if (!/^(checkout\.session\.|customer\.subscription\.|invoice\.)/.test(event.type)) return;
    const customer = event.data.object.customer;
    if (typeof customer === 'string') run('UPDATE accounts SET billing_due=0 WHERE customer=?', customer);
  }

  async function syncOne(now = Date.now()) {
    if (syncing) return false;
    const row = get('SELECT id, customer FROM accounts WHERE customer IS NOT NULL AND billing_due<=? ORDER BY billing_due, id LIMIT 1', now);
    if (!row) return false;
    syncing = true;
    const next = now + reconcileAfter;
    run('UPDATE accounts SET billing_due=? WHERE id=?', next, row.id);
    try {
      const state = await stripe.state(row.customer);
      run('UPDATE accounts SET entitled=? WHERE id=?', Number(state.paid), row.id);
    } catch {
      run('UPDATE accounts SET billing_due=? WHERE id=? AND billing_due=?', now + retryAfter, row.id, next);
      report(`Stripe state unavailable for account ${row.id}`);
    } finally {
      syncing = false;
    }
    return true;
  }

  async function createOne() {
    if (creating) return;
    // Every box that may exist costs the operator, stopped or not: paid signups past the cap wait, queued.
    const { boxes: existing } = get("SELECT count(*) AS boxes FROM accounts WHERE box_state<>'none'");
    if (existing >= maxBoxes) return;
    const row = get("SELECT id, handle FROM accounts WHERE entitled=1 AND box_state='none' ORDER BY id LIMIT 1");
    if (!row) return;
    creating = true;
    run("UPDATE accounts SET box_state='creating' WHERE id=?", row.id);
    try {
      const box = await boxes.create(row);
      run("UPDATE accounts SET box_state='running', instance=?, node=?, face=?, setup=? WHERE id=?",
        box.instance, box.node, box.face, box.setup, row.id);
    } catch {
      // Agent37 may already have the box. Never reissue an ambiguous paid create.
      run("UPDATE accounts SET box_state='uncertain' WHERE id=?", row.id);
      report(`Inspect Agent37 before retrying creation for account ${row.id}`);
    } finally {
      creating = false;
    }
  }

  async function powerOne(now = Date.now()) {
    if (powering) return;
    const row = get(`SELECT id, entitled, instance FROM accounts WHERE instance IS NOT NULL AND box_due<=?
      AND ((entitled=0 AND box_state IN ('running','starting','stopping'))
        OR (entitled=1 AND box_state IN ('stopped','starting','stopping')))
      ORDER BY (entitled=0) DESC, box_due, id LIMIT 1`, now);
    if (!row) return;
    powering = true;
    const running = Boolean(row.entitled);
    run('UPDATE accounts SET box_state=? WHERE id=?', running ? 'starting' : 'stopping', row.id);
    try {
      await boxes.power(row.instance, running);
      run('UPDATE accounts SET box_state=?, box_due=0 WHERE id=?', running ? 'running' : 'stopped', row.id);
    } catch {
      run('UPDATE accounts SET box_due=? WHERE id=?', now + retryAfter, row.id);
      report(`Agent37 power state unavailable for account ${row.id}`);
    } finally {
      powering = false;
    }
  }

  function start() {
    run("UPDATE accounts SET box_state='uncertain' WHERE box_state='creating'");
    const safe = (fn) => () => fn().catch(() => report('Reconciliation tick failed'));
    const billingTick = setInterval(safe(async () => {
      for (let i = 0; i < 20 && await syncOne(); i++) {
        // Drain the oldest Stripe changes first, in bounded batches.
      }
      run('DELETE FROM sessions WHERE expires<=?', Date.now());
    }), 2000);
    const createTick = setInterval(safe(createOne), 5000);
    const powerTick = setInterval(safe(powerOne), 5000);
    return () => { for (const tick of [billingTick, createTick, powerTick]) clearInterval(tick); };
  }

  return { checkout, webhook, syncOne, createOne, powerOne, start };
}
