/*
 * vim:tw=80:ai:tabstop=4:softtabstop=4:shiftwidth=4:expandtab
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 *
 * (C) Copyright Kevin Timmerman 2007
 */

#ifndef USBLAN_H
#define USBLAN_H

#include <vector>

#include "libconcord.h"
#include "lc_internal.h"

int InitializeUsbLan(void);
int ShutdownUsbLan(void);
int FindUsbLanRemote(void);
int UsbLan_Write(unsigned int len, uint8_t *data);
/* timeout_ms 0: as long as the transport waits by itself. */
int UsbLan_Read(unsigned int &len, uint8_t *data, unsigned int timeout_ms = 0);
int GetXMLUserRFSetting(char **data);

/*
 * Fetch `path` from the remote's FTP server over the transport FindUsbLanRemote()
 * chose, logged in as `user`/`password`, into `out`. For what the region protocol
 * will not hand back: a Harmony 1000 is written its configuration but never reads
 * it out, while its ftpd serves the file it was written to.
 *
 * One login attempt only: a remote whose ftpd sees repeated wrong logins stops
 * answering until it restarts. Returns 0, LC_ERROR_CONNECT when nothing answers
 * on the FTP port, LC_ERROR_UNSUPP when the login is refused, LC_ERROR_READ when
 * the file cannot be fetched, or a network error.
 */
int UsbLan_GetFile(const char *user, const char *password, const char *path,
                   std::vector<uint8_t> &out, lc_callback cb, void *cb_arg,
                   uint32_t cb_stage);

#endif
