#ifndef LANG_H
#define LANG_H

#include <windows.h>

/*
 * Interface language. The source text is English and doubles as the lookup key;
 * anything without a translation stays English. API names, arguments and the
 * control channel are never translated.
 */
void LangInit(const char *ini_path);          /* before the first window */
BOOL LangIsTurkish(void);
void LangSave(const char *ini_path, BOOL turkish); /* used at the next start */

const char *T(const char *english);           /* translated text, or english itself */
void LangMenu(HMENU menu);                    /* translate a menu and its submenus */
void LangWindow(HWND hwnd);                   /* translate a window and its controls */

#endif
