**Fleet now requires Synapse Channel 0.99.81.** Upgrade both packages
together. Core refuses a malformed journal instance record instead of
converting it, and carries the 0.99.80 fix for peers that close immediately
after sending one frame. The diagnostic compatibility window is unchanged.
