package explorer

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/jamesh000/hotstuff-2chain/execution"
)

const (
	blocksPerPage = 20
	rowsPerPage   = 25
)

const helpCommon = `  refresh                      download blocks committed since the last sync
  info                         summary of the downloaded chain
  help                         this help
  quit                         exit`

const helpChain = `block mode:
  blocks [all] [page]          list blocks with transactions (all: include empty blocks)
  block <height|tip|digest>    open a block (digest: a prefix of its base64 digest)
`

const helpBlock = `in a block:
  txs [page]                   list the block's transactions
  next [all], prev [all]       open the next/previous block with transactions (all: any block)
  state                        browse the state after this block
  back                         leave the block
  blocks, block ...            as in block mode
`

const helpState = `state mode (state after the block):
  devices [page]               list registered devices
  users [page]                 list users (root issuer, device owners, users holding permissions)
  perms <user>                 a user's permissions on every device
  device <device>              who has what on a device
  back                         leave state mode
users: a # from 'users', a prefix of their base64 id, or "root"
devices: a # from 'devices' or a prefix of their hex id
`

// cli is the interactive session. With block nil it's in block mode; with a
// block selected it's in that block; with index set it's in state mode.
type cli struct {
	ctx    context.Context
	chain  *Chain
	syncer *Syncer
	out    io.Writer

	block *BlockEntry
	index *Index
}

func (c *cli) run(in io.Reader) error {
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	for {
		fmt.Fprint(c.out, c.prompt())
		if !scanner.Scan() {
			fmt.Fprintln(c.out)
			return scanner.Err()
		}

		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if c.exec(strings.ToLower(fields[0]), fields[1:]) {
			return nil
		}
	}
}

func (c *cli) prompt() string {
	switch {
	case c.index != nil:
		return fmt.Sprintf("state@%d> ", c.block.Height)
	case c.block != nil:
		return fmt.Sprintf("block %d> ", c.block.Height)
	default:
		return "explorer> "
	}
}

func (c *cli) printf(format string, args ...any) {
	fmt.Fprintf(c.out, format, args...)
}

// exec runs a command and reports whether to quit.
func (c *cli) exec(cmd string, args []string) bool {
	switch cmd {
	case "quit", "exit":
		return true
	case "help", "?":
		c.help()
		return false
	case "refresh":
		c.refresh()
		return false
	case "info":
		c.info()
		return false
	}

	if c.index != nil {
		switch cmd {
		case "devices":
			c.devices(args)
		case "users":
			c.users(args)
		case "perms":
			c.perms(args)
		case "device":
			c.device(args)
		case "back":
			c.index = nil
		default:
			c.unknown(cmd)
		}
		return false
	}

	switch cmd {
	case "blocks":
		c.blocks(args)
	case "block":
		c.openBlock(args)
	case "txs":
		if c.requireBlock() {
			c.txs(args)
		}
	case "next", "prev":
		if c.requireBlock() {
			c.step(cmd == "next", len(args) > 0 && strings.EqualFold(args[0], "all"))
		}
	case "state":
		if c.requireBlock() {
			c.enterState()
		}
	case "back":
		if c.requireBlock() {
			c.block = nil
		}
	default:
		c.unknown(cmd)
	}
	return false
}

func (c *cli) unknown(cmd string) {
	c.printf("unknown command %q in this mode; type 'help'\n", cmd)
}

func (c *cli) requireBlock() bool {
	if c.block == nil {
		c.printf("no block open; use 'block <height>'\n")
		return false
	}
	return true
}

func (c *cli) help() {
	switch {
	case c.index != nil:
		c.printf("%s%s\n", helpState, helpCommon)
	case c.block != nil:
		c.printf("%s%s%s\n", helpBlock, helpChain, helpCommon)
	default:
		c.printf("%s%s\n", helpChain, helpCommon)
	}
}

func (c *cli) refresh() {
	before := c.chain.Height()
	result, err := c.syncer.Sync(c.ctx, c.chain)
	if result != nil {
		for _, w := range result.Warnings {
			c.printf("warning: %s\n", w)
		}
	}
	if err != nil {
		c.printf("refresh failed: %v\n", err)
		return
	}
	if result.NewBlocks == 0 {
		c.printf("No new blocks (height %d)\n", before)
		return
	}
	c.printf("Added %d block(s) from %v: height %d -> %d\n", result.NewBlocks, result.Source, before, c.chain.Height())
	c.printRootMismatches()
}

func (c *cli) printRootMismatches() {
	if c.chain.RootMismatches > 0 {
		c.printf("WARNING: %d block(s) have a state root that does not match the replayed state\n", c.chain.RootMismatches)
	}
}

func (c *cli) info() {
	nonEmpty, txs, applied := 0, 0, 0
	for _, b := range c.chain.Blocks {
		if len(b.Txs) > 0 {
			nonEmpty++
		}
		txs += len(b.Txs)
		applied += b.Applied
	}

	ix := c.chain.IndexAt(c.chain.Versions() - 1)

	c.printf("height:        %d (tip %v)\n", c.chain.Height(), c.chain.TipDigest())
	c.printf("blocks:        %d with transactions, %d empty\n", nonEmpty, len(c.chain.Blocks)-nonEmpty)
	c.printf("transactions:  %d (%d applied, %d skipped)\n", txs, applied, txs-applied)
	c.printf("state:         %d devices, %d users, %d index versions\n", len(ix.Devices()), len(ix.Users()), c.chain.Versions())
	c.printf("root issuer:   %v\n", c.chain.RootIssuer)
	if c.chain.RootMismatches > 0 {
		c.printf("state roots:   %d MISMATCHED\n", c.chain.RootMismatches)
	} else {
		c.printf("state roots:   all match the replay\n")
	}

	// The cached index may have moved; restore state mode's
	if c.index != nil {
		c.index = c.chain.IndexAt(c.block.Version)
	}
}

// pageArgs parses an optional page number (1-based).
func pageArg(args []string) (int, bool) {
	for _, a := range args {
		if n, err := strconv.Atoi(a); err == nil {
			return n, n >= 1
		}
	}
	return 1, true
}

// page returns the [start, end) range of a page and the number of pages.
func page(total, n, size int) (int, int, int) {
	pages := max(1, (total+size-1)/size)
	n = min(n, pages)
	start := (n - 1) * size
	return start, min(start+size, total), pages
}

func (c *cli) footer(n, pages int, cmd string) {
	if pages > 1 {
		if n < pages {
			c.printf("page %d/%d ('%s %d' for the next page)\n", n, pages, cmd, n+1)
		} else {
			c.printf("page %d/%d\n", n, pages)
		}
	}
}

func (c *cli) table() *tabwriter.Writer {
	return tabwriter.NewWriter(c.out, 0, 0, 2, ' ', 0)
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (c *cli) userName(u execution.UserID) string {
	if u == c.chain.RootIssuer {
		return "root"
	}
	return short(u.String(), 12)
}

func (c *cli) blocks(args []string) {
	all := len(args) > 0 && strings.EqualFold(args[0], "all")
	n, ok := pageArg(args)
	if !ok {
		c.printf("invalid page\n")
		return
	}

	list := make([]*BlockEntry, 0)
	for _, b := range c.chain.Blocks {
		if all || len(b.Txs) > 0 {
			list = append(list, b)
		}
	}
	if len(list) == 0 {
		if all {
			c.printf("no blocks yet\n")
		} else {
			c.printf("no blocks with transactions (%d empty; 'blocks all' lists them)\n", len(c.chain.Blocks))
		}
		return
	}

	start, end, pages := page(len(list), n, blocksPerPage)
	w := c.table()
	fmt.Fprintln(w, "HEIGHT\tROUND\tTXS\tAPPLIED\tSKIPPED\tDIGEST")
	for _, b := range list[start:end] {
		fmt.Fprintf(w, "%d\t%d\t%d\t%d\t%d\t%s\n", b.Height, b.Block.Round, len(b.Txs), b.Applied, b.Skipped(), short(b.Digest.String(), 16))
	}
	w.Flush()

	cmd := "blocks"
	if all {
		cmd = "blocks all"
	}
	c.footer(min(n, pages), pages, cmd)
}

// findBlock resolves a height, "tip", or digest prefix.
func (c *cli) findBlock(ref string) (*BlockEntry, error) {
	if strings.EqualFold(ref, "tip") || strings.EqualFold(ref, "latest") {
		if b := c.chain.Block(c.chain.Height()); b != nil {
			return b, nil
		}
		return nil, fmt.Errorf("no blocks yet")
	}

	if h, err := strconv.ParseUint(ref, 10, 64); err == nil {
		if b := c.chain.Block(h); b != nil {
			return b, nil
		}
		return nil, fmt.Errorf("no block at height %d (chain height is %d)", h, c.chain.Height())
	}

	var found *BlockEntry
	for _, b := range c.chain.Blocks {
		if strings.HasPrefix(b.Digest.String(), ref) {
			if found != nil {
				return nil, fmt.Errorf("digest prefix %q is ambiguous", ref)
			}
			found = b
		}
	}
	if found == nil {
		return nil, fmt.Errorf("no block with digest prefix %q", ref)
	}
	return found, nil
}

func (c *cli) openBlock(args []string) {
	if len(args) != 1 {
		c.printf("usage: block <height|tip|digest>\n")
		return
	}
	b, err := c.findBlock(args[0])
	if err != nil {
		c.printf("%v\n", err)
		return
	}
	c.show(b)
}

func (c *cli) show(b *BlockEntry) {
	c.block = b
	c.index = nil

	block := b.Block
	c.printf("Block %d (round %d)\n", b.Height, block.Round)
	c.printf("  digest       %v\n", b.Digest)
	c.printf("  parent       %v\n", block.Parent())
	c.printf("  author       %v\n", block.Author)

	pre := "matches the replay"
	if !b.PreRootOK {
		pre = "DOES NOT MATCH the replay"
	}
	c.printf("  state root   %v (state before this block, %s)\n", block.StateRoot, pre)

	post := "unconfirmed: no later block yet"
	if next := c.chain.Block(b.Height + 1); next != nil {
		if next.PreRootOK {
			post = "confirmed by the next block"
		} else {
			post = "DOES NOT MATCH the next block"
		}
	}
	c.printf("  replayed     %v (state after this block, %s)\n", b.PostRoot, post)
	c.printf("  batches      %d\n", len(block.Payload))
	c.printf("  transactions %d (%d applied, %d skipped)\n", len(b.Txs), b.Applied, b.Skipped())

	if len(b.Txs) > 0 {
		c.printf("\n")
		c.txs(nil)
	}
}

func (c *cli) step(forward, all bool) {
	h := c.block.Height
	for {
		if forward {
			h++
		} else {
			h--
		}
		b := c.chain.Block(h)
		if b == nil {
			c.printf("no %s block", map[bool]string{true: "next", false: "previous"}[forward])
			if !all {
				c.printf(" with transactions")
			}
			c.printf("\n")
			return
		}
		if all || len(b.Txs) > 0 {
			c.show(b)
			return
		}
	}
}

func (c *cli) txs(args []string) {
	b := c.block
	if len(b.Txs) == 0 {
		c.printf("block %d has no transactions\n", b.Height)
		return
	}
	n, ok := pageArg(args)
	if !ok {
		c.printf("invalid page\n")
		return
	}

	start, end, pages := page(len(b.Txs), n, rowsPerPage)
	w := c.table()
	fmt.Fprintln(w, "#\tTYPE\tNONCE\tDETAILS\tRESULT")
	for i := start; i < end; i++ {
		e := b.Txs[i]
		kind, details := c.describe(e)
		result := "applied"
		if !e.Result.Applied() {
			result = "skipped: " + e.Result.Err.Error()
		}
		nonce := "-"
		if e.Tx != nil {
			nonce = fmt.Sprint(e.Tx.Nonce)
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", i+1, kind, nonce, details, result)
	}
	w.Flush()
	c.footer(min(n, pages), pages, "txs")
}

func (c *cli) describe(e TxEntry) (string, string) {
	tx := e.Tx
	if tx == nil {
		return "invalid", fmt.Sprintf("malformed (%d bytes)", e.Size)
	}

	device := short(tx.Device.String(), 12)
	switch tx.Type {
	case execution.TxDeviceRegistration:
		details := fmt.Sprintf("device %s to %s", device, c.userName(tx.User))
		if tx.Issuer != c.chain.RootIssuer {
			details += " by " + c.userName(tx.Issuer)
		}
		return "register", details
	case execution.TxPermissionGrant:
		return "grant", fmt.Sprintf("%v on %s to %s by %s", tx.Permission, device, c.userName(tx.User), c.userName(tx.Issuer))
	case execution.TxPermissionRevocation:
		return "revoke", fmt.Sprintf("%v on %s from %s by %s", tx.Permission, device, c.userName(tx.User), c.userName(tx.Issuer))
	default:
		return tx.Type.String(), ""
	}
}

func (c *cli) enterState() {
	c.index = c.chain.IndexAt(c.block.Version)
	ix := c.index
	from := "genesis"
	if ix.Height > 0 {
		from = fmt.Sprintf("block %d", ix.Height)
	}
	c.printf("State after block %d: %d devices, %d users (last changed by %s)\n",
		c.block.Height, len(ix.Devices()), len(ix.Users()), from)
	c.printf("Commands: devices, users, perms <user>, device <device>, back\n")
}

func countFlags(perms map[execution.DeviceID]execution.Flags) (owns, access, chperm int) {
	for _, f := range perms {
		if f.Has(execution.FlagOwner) {
			owns++
		}
		if f.Has(execution.FlagAccess) {
			access++
		}
		if f.Has(execution.FlagChperm) {
			chperm++
		}
	}
	return
}

func (c *cli) devices(args []string) {
	devices := c.index.Devices()
	if len(devices) == 0 {
		c.printf("no registered devices\n")
		return
	}
	n, ok := pageArg(args)
	if !ok {
		c.printf("invalid page\n")
		return
	}

	start, end, pages := page(len(devices), n, rowsPerPage)
	w := c.table()
	fmt.Fprintln(w, "#\tDEVICE\tOWNER\tOTHER USERS")
	for i := start; i < end; i++ {
		d := devices[i]
		fmt.Fprintf(w, "%d\t%v\t%s\t%d\n", i+1, d, c.userName(c.index.Owners[d]), len(c.index.DevicePerms[d])-1)
	}
	w.Flush()
	c.footer(min(n, pages), pages, "devices")
}

func (c *cli) users(args []string) {
	users := c.index.Users()
	n, ok := pageArg(args)
	if !ok {
		c.printf("invalid page\n")
		return
	}

	start, end, pages := page(len(users), n, rowsPerPage)
	w := c.table()
	fmt.Fprintln(w, "#\tUSER\tOWNS\tACCESS\tCHPERM\t")
	for i := start; i < end; i++ {
		u := users[i]
		owns, access, chperm := countFlags(c.index.UserPerms[u])
		tag := ""
		if u == c.chain.RootIssuer {
			tag = "root issuer"
		}
		fmt.Fprintf(w, "%d\t%v\t%d\t%d\t%d\t%s\n", i+1, u, owns, access, chperm, tag)
	}
	w.Flush()
	c.footer(min(n, pages), pages, "users")
}

// findUser resolves a # from the users list, "root", a base64 prefix of a
// user in the index, or any full user id.
func (c *cli) findUser(ref string) (execution.UserID, error) {
	users := c.index.Users()

	if strings.EqualFold(ref, "root") {
		return c.chain.RootIssuer, nil
	}
	if n, err := strconv.Atoi(ref); err == nil && n >= 1 && n <= len(users) {
		return users[n-1], nil
	}
	if id, err := execution.ParseUserID(ref); err == nil {
		return id, nil
	}

	var found []execution.UserID
	for _, u := range users {
		if strings.HasPrefix(u.String(), ref) {
			found = append(found, u)
		}
	}
	switch len(found) {
	case 0:
		return execution.UserID{}, fmt.Errorf("no user matches %q", ref)
	case 1:
		return found[0], nil
	default:
		return execution.UserID{}, fmt.Errorf("%q matches %d users; use a longer prefix", ref, len(found))
	}
}

// findDevice resolves a # from the devices list or a hex prefix of a
// registered device.
func (c *cli) findDevice(ref string) (execution.DeviceID, error) {
	devices := c.index.Devices()

	if n, err := strconv.Atoi(ref); err == nil && n >= 1 && n <= len(devices) && len(ref) < 8 {
		return devices[n-1], nil
	}

	ref = strings.ToLower(strings.TrimPrefix(ref, "0x"))
	var found []execution.DeviceID
	for _, d := range devices {
		if strings.HasPrefix(d.String(), ref) {
			found = append(found, d)
		}
	}
	switch len(found) {
	case 0:
		if id, err := execution.ParseDeviceID(ref); err == nil {
			return id, nil
		}
		return execution.DeviceID{}, fmt.Errorf("no registered device matches %q", ref)
	case 1:
		return found[0], nil
	default:
		return execution.DeviceID{}, fmt.Errorf("%q matches %d devices; use a longer prefix", ref, len(found))
	}
}

func (c *cli) perms(args []string) {
	if len(args) != 1 {
		c.printf("usage: perms <user>\n")
		return
	}
	user, err := c.findUser(args[0])
	if err != nil {
		c.printf("%v\n", err)
		return
	}

	label := ""
	if user == c.chain.RootIssuer {
		label = " (root issuer)"
	}
	c.printf("User %v%s\n", user, label)

	perms := c.index.UserPerms[user]
	if len(perms) == 0 {
		c.printf("  no permissions on any device\n")
		return
	}

	devices := make([]execution.DeviceID, 0, len(perms))
	for _, d := range c.index.Devices() {
		if _, ok := perms[d]; ok {
			devices = append(devices, d)
		}
	}

	w := c.table()
	fmt.Fprintln(w, "  DEVICE\tPERMISSIONS")
	for _, d := range devices {
		fmt.Fprintf(w, "  %v\t%v\n", d, perms[d])
	}
	w.Flush()
}

func (c *cli) device(args []string) {
	if len(args) != 1 {
		c.printf("usage: device <device>\n")
		return
	}
	device, err := c.findDevice(args[0])
	if err != nil {
		c.printf("%v\n", err)
		return
	}

	owner, registered := c.index.Owners[device]
	c.printf("Device %v\n", device)
	if !registered {
		c.printf("  not registered\n")
		return
	}
	c.printf("  owner  %v (%s)\n", owner, c.userName(owner))

	perms := c.index.DevicePerms[device]
	var others []execution.UserID
	for _, u := range c.index.Users() {
		if _, ok := perms[u]; ok && u != owner {
			others = append(others, u)
		}
	}
	if len(others) == 0 {
		c.printf("  no other users have permissions\n")
		return
	}

	w := c.table()
	fmt.Fprintln(w, "  USER\tPERMISSIONS")
	for _, u := range others {
		fmt.Fprintf(w, "  %v\t%v\n", u, perms[u])
	}
	w.Flush()
}
