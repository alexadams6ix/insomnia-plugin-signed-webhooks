# Signed webhooks for Insomnia

You are writing a receiver for webhooks and want to try it without waiting for a real event. This plugin sends your request signed the way Stripe, GitHub, Slack, Shopify, Svix or any sender that follows [Standard Webhooks](https://www.standardwebhooks.com/) signs it. It can also get the signature wrong on purpose, to show you whether your receiver says no.

## Install

In Insomnia open Preferences > Plugins, type `insomnia-plugin-signed-webhooks` and press Install Plugin.

## Send a signed webhook

1. Make a `POST` request to your receiver, with an example event as the body.
2. Add a header called `X-Sign-Webhook`. Its value is who signs, then the secret:

   ```
   standard whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw
   ```

3. Press Send. The plugin takes this header out and puts the real ones in.

![Two requests in Insomnia: the header "standard whsec_..." is answered with 200 OK, "standard:old whsec_..." with 401 Unauthorized](https://raw.githubusercontent.com/alexadams6ix/insomnia-plugin-signed-webhooks/main/docs/insomnia.png)

| First word | Signs like | Headers your receiver gets |
| --- | --- | --- |
| `standard` | Standard Webhooks | `webhook-id`, `webhook-timestamp`, `webhook-signature` |
| `svix` | Svix | `svix-id`, `svix-timestamp`, `svix-signature` |
| `stripe` | Stripe | `Stripe-Signature` |
| `github` | GitHub | `X-Hub-Signature-256`, `X-GitHub-Delivery` |
| `slack` | Slack | `X-Slack-Signature`, `X-Slack-Request-Timestamp` |
| `shopify` | Shopify | `X-Shopify-Hmac-Sha256`, `X-Shopify-Webhook-Id` |
| `imagera` | Imagera | `Imagera-Webhook-Id`, `-Timestamp`, `-Signature`, and the three of Standard Webhooks |

Keep the secret in an environment and write `standard {{ _.webhook_secret }}`. If you would rather pick from menus, press Ctrl+Space in the value of the header and choose "Signed webhook". (Insomnia 11 and 12 allow menus of plugins only with Preferences > Plugins > "Allow elevated access for plugins". The header works without it.)

## Get it wrong on purpose

Put a colon and one of these words after the first one, for example `stripe:old whsec_...`. Your receiver should refuse all four.

| Word | What arrives | Why it matters |
| --- | --- | --- |
| `old` | signed ten minutes ago | someone recorded a delivery and plays it back later |
| `forged` | signed with another secret | someone else sends you events |
| `changed` | body changed after signing | someone edited the event on the way |
| `unsigned` | no signature | the easiest attack, and some receivers let it through |

GitHub and Shopify sign no time, so `old` does not exist there.

To send the same delivery twice, set the header with its number yourself (`webhook-id`, `X-GitHub-Delivery` and so on). The plugin keeps it. A receiver should do the work only once.

## Good to know

- Use a secret made for tests. If you switch the plugin off, Insomnia sends the header as you wrote it, secret included.
- JSON, text and form bodies are signed exactly as they are sent. Files and multipart forms cannot be signed; you get a message instead.
- The plugin has no dependencies, asks for no permissions and works in Insomnia's plugin sandbox (Preferences > Scripting > "Sandbox all plugin code").

## How it is tested

Every change is checked against the official libraries of Standard Webhooks, Svix, Stripe and GitHub, and against the examples printed in the guides of GitHub and Slack. Then [a test](https://github.com/alexadams6ix/insomnia-plugin-signed-webhooks/actions) starts the real Insomnia 13.5 (with and without the sandbox), 12.6 and 11.6, presses Send and lets those receivers judge what arrives.

For a check of all the usual mistakes in one go, from the command line, there is [webhook-drill](https://github.com/alexadams6ix/webhook-drill).

## Who makes this

[Imagera](https://imagera.ai/), a studio for AI pictures, video, voices and music. Our [API](https://platform.imagera.ai) tells your server by webhook when a picture or a film is ready, and [its guide](https://platform.imagera.ai/docs/webhooks) shows how to check the signature. We wrote the plugin to test receivers like that. The code was written with AI assistance (Claude Code). MIT licence.
