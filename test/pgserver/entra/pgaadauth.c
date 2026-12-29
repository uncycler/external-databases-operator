/* A stand-in for the module of Azure Database for PostgreSQL. It only checks who sets a label, and what it
 * looks like. */
#include "postgres.h"

#include "catalog/pg_authid.h"
#include "commands/seclabel.h"
#include "fmgr.h"
#include "miscadmin.h"

PG_MODULE_MAGIC;

void _PG_init(void);

static void check_label(const ObjectAddress *object, const char *label)
{
	if (strcmp(GetUserNameFromId(GetUserId(), false), "operator") != 0)
		ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE), errmsg("must be a Microsoft Entra admin")));
	if (object->classId != AuthIdRelationId ||
		(label != NULL && (strncmp(label, "aadauth,oid=", 12) != 0 || strlen(label) != 12 + 36 + 13 ||
						   strcmp(label + 12 + 36, ",type=service") != 0)))
		ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("invalid label")));
}

void _PG_init(void) { register_label_provider("pgaadauth", check_label); }
