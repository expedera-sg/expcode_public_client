# expcode connector

Use an expcode server in your browser when you can reach its host only over SSH. It opens the
tunnel, signs you in with your token, and opens the page. Needs Python 3.9+ (standard library
only) and SSH access to the server's host. Nothing else: the page comes from the server.

## Set up (once)

The server's admin sends you a token and the host to use. Then:

```sh
git clone https://github.com/expedera-sg/expcode_public_client.git
cd expcode_public_client
./client.sh --setup NAME --ssh you@host
```

`NAME` is what you'll call this server. Setup checks that SSH works and that the server accepts
your token (paste it when asked; it isn't shown), and tells you who you are signed in as.

Run it again whenever you like: it re-checks everything, asks for a token only if the saved one
stops working, and changes nothing that's already right.

## Use it

```sh
./client.sh NAME        # or just ./client.sh, if you set up one server
```

It opens an SSH tunnel to the server and your browser at http://127.0.0.1:8766. Ctrl-C quits
and closes the tunnel. If the tunnel drops (say the VPN reconnects), it re-opens it by itself.

Starting a connector stops any that are already running (other servers or accounts too, with
their tunnels), once the new one has reached its server, so there is only ever one. To run two
side by side, say to compare two accounts, add `--keep-others`: the second takes the next free
port.

```sh
./client.sh --stop      # stop every connector running on this machine
```

## Update

```sh
git pull
```

## When something's wrong

| It says | Do this |
|---|---|
| cannot find the host … Is the VPN connected? | Connect the VPN. |
| … refused your SSH login | Make sure `ssh you@host` works without a password prompt. |
| SSH doesn't know …'s host key | Run `ssh you@host` once and accept the key. |
| the server refused the token | It was revoked or replaced: ask the admin, then `./client.sh --setup NAME` again. |

Your token is in `~/.config/expcode-client/NAME.token` (only you can read it). Don't share it:
anyone with it can run code on the server as you. To stop using a server, delete `NAME.json`
and `NAME.token` there.

## expcode on explatform

When expcode runs as an app on explatform, set it up against the platform instead:

```sh
./client.sh --setup NAME --ssh you@host --explatform
```

`--explatform` points the tunnel at the platform's port (8790; `--remote-port N` for another).
Setup recognises explatform by itself and uses expcode's path there (`/apps/expcode`). The token
is your platform personal token: sign in to the platform once (your admin gives you an account),
make one on your Account page, and paste it when setup asks. If setup says your account has no
access to expcode, ask the platform's admin to grant it.

Everything else is the same: `./client.sh NAME` opens the page, with the platform's top bar.

## How it works

The connector listens on 127.0.0.1 only and passes your browser's requests to the server, adding
your token; your browser never sees the token, and it refuses requests from other websites. The
server decides what your account gets.
