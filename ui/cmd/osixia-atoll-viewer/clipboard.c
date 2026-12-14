// Only explicit root-authorized guest clipboard operations. No GtkClipboard.
#include <gtk/gtk.h>
#include <spice/vd_agent.h>
#include "clipboard.h"

extern void clipboardResult(unsigned long long id, void *text, int size, int ok);
extern void clipboardAgentConnected(void);
static SpiceMainChannel *clip_channel;
static guint64 current;
static gboolean reading, offered, poisoned;
static guint8 *contents;
static gsize length;

static void wipe(void) {
    if (contents) { volatile guint8 *p = contents; for(gsize i=0;i<length;i++) p[i]=0; g_free(contents); }
    contents=NULL; length=0;
}
static void release_local(void) {
    wipe();
    if(current && !reading && clip_channel) spice_main_channel_clipboard_selection_release(clip_channel, VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD);
    current=0; reading=FALSE;
}
static gboolean grabbed(SpiceMainChannel *c, guint selection, gpointer types, guint ntypes, gpointer unused) {
    g_signal_stop_emission_by_name(c,"main-clipboard-selection-grab");
    if(selection!=VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD) return TRUE;
    // A guest taking ownership ends the previous delivered clipboard lease.
    if(current && !reading) {wipe();current=0;}
    offered=FALSE;
    if(ntypes<=256 && types) for(guint i=0;i<ntypes;i++) if(((guint32*)types)[i]==VD_AGENT_CLIPBOARD_UTF8_TEXT) offered=TRUE;
    if(current && reading) {guint64 id=current;current=0;reading=FALSE;poisoned=TRUE;clipboardResult(id,NULL,0,FALSE);}
    return TRUE;
}
static void released(SpiceMainChannel *c, guint selection, gpointer unused) {
    g_signal_stop_emission_by_name(c,"main-clipboard-selection-release");
    if(selection!=VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD) return;
    offered=FALSE;
    if(current && reading) {guint64 id=current;current=0;reading=FALSE;poisoned=TRUE;clipboardResult(id,NULL,0,FALSE);}
}
static void received(SpiceMainChannel *c, guint selection, guint type, gpointer text, guint size, gpointer unused) {
    g_signal_stop_emission_by_name(c,"main-clipboard-selection");
    if(!current || !reading) return;
    guint64 id=current;current=0;reading=FALSE;
    gboolean ok=selection==VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD && type==VD_AGENT_CLIPBOARD_UTF8_TEXT && size>0 && size<=65536 && text;
    if(!ok) poisoned=TRUE;
    clipboardResult(id,ok?text:NULL,ok?(int)size:0,ok);
}
static gboolean requested(SpiceMainChannel *c, guint selection, guint type, gpointer unused) {
    g_signal_stop_emission_by_name(c,"main-clipboard-selection-request");
    if(current && !reading && contents && selection==VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD && type==VD_AGENT_CLIPBOARD_UTF8_TEXT) {
        spice_main_channel_clipboard_selection_notify(c,selection,type,contents,length);
        return TRUE;
    }
    // Never fall back to the host clipboard, including unsupported selections.
    spice_main_channel_clipboard_selection_notify(c,selection,VD_AGENT_CLIPBOARD_NONE,NULL,0);
    return TRUE;
}
static void agent_changed(SpiceMainChannel *c, gpointer unused) {
    gboolean connected=FALSE;g_object_get(c,"agent-connected",&connected,NULL);
    if(connected) clipboardAgentConnected();
    if(!connected) {
        if(current && reading) {clipboardResult(current,NULL,0,FALSE);poisoned=TRUE;}
        release_local();offered=FALSE;
    }
}
void atoll_clipboard_setup(SpiceMainChannel *c) {
    // spice-gtk tests size < max-clipboard, whereas our public bound is <=.
    clip_channel=c;g_object_set(c,"max-clipboard",65537,NULL);
    g_signal_connect(c,"main-clipboard-selection-grab",G_CALLBACK(grabbed),NULL);
    g_signal_connect(c,"main-clipboard-selection-release",G_CALLBACK(released),NULL);
    g_signal_connect(c,"main-clipboard-selection",G_CALLBACK(received),NULL);
    g_signal_connect(c,"main-clipboard-selection-request",G_CALLBACK(requested),NULL);
    g_signal_connect(c,"main-agent-update",G_CALLBACK(agent_changed),NULL);
    agent_changed(c,NULL);
}
struct operation {guint64 id;guint8 *text;int size;int read;};
static gboolean start(gpointer ptr) {
    struct operation *o=ptr;
    gboolean connected=FALSE;
    if(clip_channel) g_object_get(clip_channel,"agent-connected",&connected,NULL);
    // A newly authorized delivery supersedes an earlier WRITE lease. Its
    // eventual EOF must not revoke this new one (cancellation checks its id).
    if(current && !reading && !o->read) release_local();
    if(!connected || current || (o->read && (!offered || poisoned))) {clipboardResult(o->id,NULL,0,FALSE);goto done;}
    current=o->id;reading=o->read;
    if(reading) spice_main_channel_clipboard_selection_request(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,VD_AGENT_CLIPBOARD_UTF8_TEXT);
    else {
        contents=o->text;length=o->size;o->text=NULL;
        guint32 type=VD_AGENT_CLIPBOARD_UTF8_TEXT;
        spice_main_channel_clipboard_selection_grab(clip_channel,VD_AGENT_CLIPBOARD_SELECTION_CLIPBOARD,&type,1);
        clipboardResult(o->id,NULL,0,TRUE);
    }
done:
    if(o->text){volatile guint8 *p=o->text;for(int i=0;i<o->size;i++)p[i]=0;g_free(o->text);}g_free(o);return G_SOURCE_REMOVE;
}
void atoll_clipboard_start(unsigned long long id, const void *text, int size, int read) {
    struct operation *o=g_new0(struct operation,1);o->id=id;o->size=size;o->read=read;
    if(size) o->text=g_memdup2(text,size);
    g_idle_add(start,o);
}
static gboolean cancel(gpointer ptr) {
    guint64 id=*(guint64*)ptr;g_free(ptr);
    if(current==id){if(reading)poisoned=TRUE;release_local();}
    return G_SOURCE_REMOVE;
}
void atoll_clipboard_cancel(unsigned long long id) {guint64 *p=g_new(guint64,1);*p=id;g_idle_add(cancel,p);}
