package main

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const ebpfObjectFile = "xdp-drop.o"

type EBPFManager struct {
	coll        *ebpf.Collection
	link        link.Link
	blockedPort uint16
	ifaceName   string
	attached    bool
}

// Load the eBPF program and prepare collection
func (m *EBPFManager) Load() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("failed to remove memlock: %w", err)
	}

	spec, err := ebpf.LoadCollectionSpec(ebpfObjectFile)
	if err != nil {
		return fmt.Errorf("loading collection spec: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("creating collection: %w", err)
	}

	m.coll = coll
	return nil
}

// Update blocked port in map
func (m *EBPFManager) UpdateBlockedPort(port uint16) error {
	if m.coll == nil {
		return fmt.Errorf("collection not loaded")
	}
	m.blockedPort = port
	blockedPortMap := m.coll.Maps["blocked_port_map"]
	if blockedPortMap == nil {
		return fmt.Errorf("blocked_port_map not found")
	}
	key := uint32(0)
	return blockedPortMap.Update(key, port, ebpf.UpdateAny)
}

// Attach the loaded program to a given interface
func (m *EBPFManager) AttachToInterface(ifaceName string) error {
	if m.coll == nil {
		return fmt.Errorf("collection not loaded")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return fmt.Errorf("finding interface %s: %w", ifaceName, err)
	}

	// Find XDP program (assuming exactly one XDP program)
	var xdpProg *ebpf.Program
	for _, p := range m.coll.Programs {
		if p.Type() == ebpf.XDP {
			xdpProg = p
			break
		}
	}
	if xdpProg == nil {
		return fmt.Errorf("no XDP program found")
	}

	lnk, err := link.AttachXDP(link.XDPOptions{
		Program:   xdpProg,
		Interface: iface.Index,
	})
	if err != nil {
		return fmt.Errorf("attaching XDP: %w", err)
	}

	m.link = lnk
	m.ifaceName = ifaceName
	m.attached = true
	return nil
}

// Detach program and cleanup
func (m *EBPFManager) Detach() error {
	if m.link != nil {
		if err := m.link.Close(); err != nil {
			return err
		}
		m.link = nil
	}
	m.attached = false
	if m.coll != nil {
		m.coll.Close()
	}
	return nil
}

// Bubble Tea model
type model struct {
	manager    *EBPFManager
	inputMode  bool
	inputValue string
	status     string
	errMsg     string
	ports      []uint16
	cursor     int
	quitting   bool
}

func initialModel() model {
	return model{
		manager: &EBPFManager{},
		ports:   []uint16{},
	}
}

func (m model) Init() tea.Cmd {
	return func() tea.Msg {
		// Load eBPF collection initially
		if err := m.manager.Load(); err != nil {
			return errMsg{err}
		}
		// Default attach to "lo"
		if err := m.manager.AttachToInterface("lo"); err != nil {
			return errMsg{err}
		}
		m.status = "Attached to lo"
		return nil
	}
}

type errMsg struct{ err error }

func (e errMsg) Error() string { return e.err.Error() }

// Update manages key presses and logic
func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {

	case tea.KeyMsg:
		if m.inputMode {
			switch msg.String() {
			case "enter":
				// Parse input value as port
				val := strings.TrimSpace(m.inputValue)
				p, err := strconv.ParseUint(val, 10, 16)
				if err != nil || p == 0 {
					m.errMsg = "Invalid port. Enter number 1-65535"
					m.inputValue = ""
					return m, nil
				}
				port := uint16(p)
				// Update map & list
				if err := m.manager.UpdateBlockedPort(port); err != nil {
					m.errMsg = fmt.Sprintf("Failed to update port: %s", err)
					return m, nil
				}
				m.ports = append(m.ports, port)
				m.errMsg = ""
				m.inputValue = ""
				m.inputMode = false
				m.status = fmt.Sprintf("Blocked port %d updated", port)
				return m, nil

			case "esc":
				// Cancel input mode
				m.inputMode = false
				m.inputValue = ""
				m.errMsg = ""
				return m, nil

			case "backspace":
				if len(m.inputValue) > 0 {
					m.inputValue = m.inputValue[:len(m.inputValue)-1]
				}
				return m, nil

			default:
				if len(msg.Runes) == 1 && msg.Runes[0] >= '0' && msg.Runes[0] <= '9' {
					m.inputValue += string(msg.Runes)
				}
				return m, nil
			}
		}

		// Normal mode keybindings
		switch msg.String() {
		case "a":
			m.inputMode = true
			m.errMsg = ""
			m.inputValue = ""
			return m, nil
		case "q", "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		case "d":
			if m.manager.attached {
				m.manager.Detach()
				m.status = "Detached"
				m.ports = nil
			}
			return m, nil
		}

	case errMsg:
		m.errMsg = msg.Error()
		return m, nil
	}

	return m, nil
}

// View renders the UI
func (m model) View() string {
	if m.quitting {
		return "Bye!\n"
	}

	var b strings.Builder
	b.WriteString("eBPF TCP Packet Blocker\n\n")

	b.WriteString(fmt.Sprintf("Status: %s\n\n", m.status))

	if len(m.ports) == 0 {
		b.WriteString("No blocked ports.\n")
	} else {
		b.WriteString("Blocked Port:\n")
        b.WriteString(fmt.Sprintf(" %d\n", m.ports[len(m.ports)-1]))
	}

	b.WriteString("\nCommands:\n")
	b.WriteString(" a - Add port to block\n")
	b.WriteString(" d - Detach eBPF program\n")
	b.WriteString(" q - Quit\n")

	if m.inputMode {
		b.WriteString("\nEnter port number to block (ESC to cancel):\n")
		b.WriteString("> " + m.inputValue)
		if m.errMsg != "" {
			b.WriteString("\nError: " + m.errMsg)
		}
	} else if m.errMsg != "" {
		b.WriteString("\nError: " + m.errMsg + "\n")
	}

	return b.String()
}

func main() {
	p := tea.NewProgram(initialModel())
	if err := p.Start(); err != nil {
		fmt.Printf("Error running program: %v\n", err)
		os.Exit(1)
	}

	// Attach Ctrl+C signal handler to cleanup eBPF on exit
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-c
		p.Quit()
	}()
}
