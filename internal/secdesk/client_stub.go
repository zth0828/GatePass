//go:build !windows

package secdesk

// Client is a non-Windows stub so cross-platform packages compile cleanly.
type Client struct{}

func NewClient() *Client                                  { return &Client{} }
func (c *Client) Close()                                  {}
func (c *Client) Available() bool                         { return false }
func (c *Client) State() (State, error)                   { return State{}, ErrUnsupported }
func (c *Client) CapturePNG(int) ([]byte, State, error)   { return nil, State{}, ErrUnsupported }
func (c *Client) ApproveUACYes() error                    { return ErrUnsupported }
func (c *Client) ApproveUACClick(float64, float64) error  { return ErrUnsupported }
func (c *Client) ExecAction(ExecActionRequest) (ExecActionResponse, error) {
	return ExecActionResponse{}, ErrUnsupported
}
func (c *Client) ExecAdhoc(ExecAdhocRequest) (ExecActionResponse, error) {
	return ExecActionResponse{}, ErrUnsupported
}
func (c *Client) AddAction(AddActionRequest) (ExecActionResponse, error) {
	return ExecActionResponse{}, ErrUnsupported
}

func RunService(string) error { return ErrUnsupported }
func RunAgent() error         { return ErrUnsupported }
func Install() error          { return ErrUnsupported }
func Uninstall() error        { return ErrUnsupported }
