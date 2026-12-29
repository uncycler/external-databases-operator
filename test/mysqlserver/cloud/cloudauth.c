/* Stand-ins for the authentication plugins of Amazon RDS and Azure. Like the real ones, they take a token in
 * clear text, but there is only one valid token. The structures are those of the server's plugin API, of which
 * the images have no headers. */
#define TOKEN "cloud-token"

struct vio {
	int (*read_packet)(struct vio *, unsigned char **);
	int (*write_packet)(struct vio *, const unsigned char *, int);
	void (*info)(struct vio *, void *);
};

static int authenticate(struct vio *vio, void *info)
{
	unsigned char *sent;
	int length = vio->read_packet(vio, &sent);
	(void)info;
	if (length != sizeof(TOKEN)) /* with the final zero */
		return 0;
	for (int i = 0; i < length; i++)
		if (sent[i] != TOKEN[i])
			return 0;
	return -1; /* CR_OK */
}

#ifdef MARIADB
#define PLUGIN_API 0x0104
struct auth {
	int version;
	const char *client_plugin;
	int (*authenticate)(struct vio *, void *);
	void *hash_password, *preprocess_hash;
};
static struct auth handler = {0x0202, "mysql_clear_password", authenticate, 0, 0};
#else
#define PLUGIN_API 0x010B
static int generate(char *out, unsigned *out_length, const char *in, unsigned length)
{
	for (unsigned i = 0; i < length; i++)
		out[i] = in[i];
	*out_length = length;
	return 0;
}
static int validate(char *in, unsigned length) { return (void)in, (void)length, 0; }
static int set_salt(const char *in, unsigned length, unsigned char *salt, unsigned char *salt_length)
{
	(void)in, (void)length, (void)salt;
	*salt_length = 0;
	return 0;
}
struct auth {
	int version;
	const char *client_plugin;
	int (*authenticate)(struct vio *, void *);
	int (*generate)(char *, unsigned *, const char *, unsigned);
	int (*validate)(char *, unsigned);
	int (*set_salt)(const char *, unsigned, unsigned char *, unsigned char *);
	unsigned long flags;
	void *compare;
};
static struct auth handler = {0x0201, "mysql_clear_password", authenticate, generate, validate, set_salt, 0, 0};
#endif

struct plugin {
	int type;
	void *info;
	const char *name, *author, *description;
	int license;
	void *init;
#ifndef MARIADB
	void *check_uninstall;
#endif
	void *deinit;
	unsigned version;
	void *status, *variables, *reserved;
	unsigned long flags;
};

int _mysql_plugin_interface_version_ = PLUGIN_API;
int _mysql_sizeof_struct_st_plugin_ = sizeof(struct plugin);
struct plugin _mysql_plugin_declarations_[] = {
	{.type = 7, .info = &handler, .name = "AWSAuthenticationPlugin", .author = "test", .description = "test", .license = 1, .version = 1},
	{.type = 7, .info = &handler, .name = "aad_auth", .author = "test", .description = "test", .license = 1, .version = 1},
	{0},
};
