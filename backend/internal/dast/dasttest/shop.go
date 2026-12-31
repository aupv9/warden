package dasttest

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// signedIn serves only sessions, by bearer token or cookie.
func (a *App) signedIn(h func(http.ResponseWriter, *http.Request, Account)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, ok := a.user(r)
		if !ok {
			fail(w, 401, "sign in first")
			return
		}
		h(w, r, u)
	}
}

// echo sends the request's headers back, credentials included: what a scan
// keeps must not hold them.
func (a *App) echo(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	for k := range r.Header {
		out[k] = r.Header.Get(k)
	}
	reply(w, 200, map[string]any{"headers": out})
}

func (a *App) listOrders(w http.ResponseWriter, _ *http.Request, u Account) {
	a.mu.Lock()
	defer a.mu.Unlock()
	mine := []order{}
	for _, o := range a.orders {
		if o.Owner == u.Username {
			mine = append(mine, *o)
		}
	}
	slices.SortFunc(mine, func(x, y order) int { return x.ID - y.ID })
	reply(w, 200, map[string]any{"items": mine[:min(len(mine), 100)]})
}

func (a *App) createOrder(w http.ResponseWriter, r *http.Request, u Account) {
	if a.opt.Mode == BrokenSetup {
		fail(w, 503, "the warehouse is closed")
		return
	}
	in := struct {
		Item      string   `json:"item"`
		Quantity  int      `json:"quantity"`
		UnitPrice *float64 `json:"unit_price"`
		Discount  float64  `json:"discount"`
	}{Quantity: 1}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, 400, "bad request")
		return
	}
	o := order{Owner: u.Username, Item: "mug", Quantity: in.Quantity, UnitPrice: MugPrice, Discount: in.Discount, Status: "new"}
	// Flaw value-domain: the client sets the price, and nothing is checked.
	if in.UnitPrice != nil {
		o.UnitPrice = *in.UnitPrice
	}
	if a.fixed() && (o.Quantity < 1 || o.Quantity > 100 || o.UnitPrice != MugPrice || o.Discount < 0 || o.Discount > 50) {
		fail(w, 422, "quantity, unit_price or discount is out of range")
		return
	}
	o.price()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.orders) >= maxKept {
		fail(w, 507, "too many orders")
		return
	}
	a.nextOrder++
	o.ID = a.nextOrder
	a.orders[o.ID] = &o
	reply(w, 201, o)
}

// withOrder finds the order in the path for its owner or an admin. Flaw bola:
// when any is set, the owner isn't checked.
func (a *App) withOrder(w http.ResponseWriter, r *http.Request, u Account, anyOwner bool, f func(*order)) {
	id, err := strconv.Atoi(r.PathValue("id"))
	a.mu.Lock()
	defer a.mu.Unlock()
	o := a.orders[id]
	if err != nil || o == nil || o.Owner != u.Username && u.Role != "admin" && !anyOwner {
		fail(w, 404, "no such order")
		return
	}
	f(o)
}

func (a *App) getOrder(w http.ResponseWriter, r *http.Request, u Account) {
	a.withOrder(w, r, u, !a.fixed(), func(o *order) { reply(w, 200, o) })
}

func (a *App) deleteOrder(w http.ResponseWriter, r *http.Request, u Account) {
	a.withOrder(w, r, u, false, func(o *order) {
		if o.ID == AliceOrder || o.ID == BobOrder {
			fail(w, 409, "this order stays")
			return
		}
		delete(a.orders, o.ID)
		w.WriteHeader(204)
	})
}

func (a *App) applyVoucher(w http.ResponseWriter, r *http.Request, u Account) {
	var in struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Code != Voucher {
		fail(w, 422, "no such voucher")
		return
	}
	a.withOrder(w, r, u, false, func(o *order) {
		// Flaw voucher-reuse: nobody asks whether it was used already.
		if a.fixed() && slices.Contains(o.vouchers, in.Code) {
			fail(w, 409, "the voucher was used already")
			return
		}
		if len(o.vouchers) < 100 {
			o.vouchers = append(o.vouchers, in.Code)
		}
		o.Discount += 10
		o.price()
		reply(w, 200, o)
	})
}

func (a *App) payOrder(w http.ResponseWriter, r *http.Request, u Account) {
	a.withOrder(w, r, u, false, func(o *order) {
		if o.Status != "new" {
			fail(w, 409, "the order is "+o.Status)
			return
		}
		o.Status = "paid"
		reply(w, 200, o)
	})
}

func (a *App) shipOrder(w http.ResponseWriter, r *http.Request, u Account) {
	a.withOrder(w, r, u, false, func(o *order) {
		// Flaw skipped-step: an order nobody paid is shipped.
		if o.Status == "shipped" || a.fixed() && o.Status != "paid" {
			fail(w, 409, "the order is "+o.Status)
			return
		}
		o.Status = "shipped"
		reply(w, 200, o)
	})
}

func (a *App) wallet(w http.ResponseWriter, _ *http.Request, u Account) {
	a.mu.Lock()
	defer a.mu.Unlock()
	reply(w, 200, map[string]int{"balance": a.wallets[u.Username]})
}

// setWallet puts a wallet in a known state, for tests that need one.
func (a *App) setWallet(w http.ResponseWriter, r *http.Request, u Account) {
	if a.opt.Mode == BrokenSetup {
		fail(w, 503, "the bank is closed")
		return
	}
	var in struct {
		Balance int `json:"balance"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Balance < 0 || in.Balance > 1000 {
		fail(w, 422, "balance must be 0 to 1000")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wallets[u.Username] = in.Balance
	reply(w, 200, map[string]int{"balance": in.Balance})
}

// raceWindow is wide enough for parallel requests through a proxy to meet.
const raceWindow = 100 * time.Millisecond

func (a *App) withdraw(w http.ResponseWriter, r *http.Request, u Account) {
	var in struct {
		Amount int `json:"amount"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Amount < 1 || in.Amount > 1000 {
		fail(w, 422, "amount must be 1 to 1000")
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.wallets[u.Username] < in.Amount {
		fail(w, 409, "not enough money")
		return
	}
	if !a.fixed() { // flaw withdraw-race: the check and the withdrawal are apart
		a.mu.Unlock()
		time.Sleep(raceWindow)
		a.mu.Lock()
	}
	a.wallets[u.Username] -= in.Amount
	reply(w, 200, map[string]int{"balance": a.wallets[u.Username]})
}

func (a *App) adminUsers(w http.ResponseWriter, _ *http.Request, u Account) {
	// Flaw bfla: being signed in is all it takes.
	if a.fixed() && u.Role != "admin" {
		fail(w, 403, "admins only")
		return
	}
	users := []map[string]string{}
	for _, name := range []string{"alice", "bob", "carol"} {
		users = append(users, map[string]string{"username": name, "role": a.accounts[name].Role})
	}
	reply(w, 200, map[string]any{"items": users})
}
