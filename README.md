# Meerk for Claude

This repository is Meerk's plugin marketplace for Claude. It holds one Plugin, **Meerk**: an independent safety layer for Claude Cowork. Before Claude carries out a supported action, Meerk checks it against your protection settings.

You need a Meerk account: sign up at https://app.getmeerk.com.

## Add it in Claude

1. In Claude, open **Plugins** and select **Add › Add marketplace › Add from a repository**.
2. Enter `getmeerk/meerk-plugin` and select **Sync**.
3. Install **Meerk** from the list.
4. Follow the **Setup** section of the [Plugin's README](plugins/meerk/README.md).

Use one Meerk Plugin at a time. The Plugin's README lists its known limits, such as Team and Enterprise admins who don't allow outside marketplaces.

## Updates

Keep **Sync automatically** on when you add the marketplace. If Claude hasn't updated Meerk by itself, Meerk tells you in your Cowork task when a newer version is out. To update, open **Plugins** in Claude and select **Add › Manage marketplaces**. In the menu next to **meerk-plugin**, select **Check for updates**, then start a new task.

## What's in this repository

- `.claude-plugin/marketplace.json`: the list Claude reads.
- `plugins/meerk/`: the Plugin. Its [README](plugins/meerk/README.md) says what it runs, what it sends and where, and what it changes in Claude.

The files here are released from Meerk's own source. Please report problems through the support link below.

## License

Apache License 2.0. The full text is in the `LICENSE` file. Copyright 2026 Meerk.

The license covers the Plugin's code. It doesn't cover meerk Cloud, and it gives no right to use the Meerk name or logo.

## Support and privacy

- Support: https://getmeerk.com/contact
- Privacy policy: https://getmeerk.com/privacy
- Terms: https://getmeerk.com/terms
- Security: https://getmeerk.com/security
