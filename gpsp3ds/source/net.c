#include <3ds.h>
#include <malloc.h>
#include <pthread.h>
#include <stdlib.h>
#include "net.h"

#define SOC_SIZE 0x40000

static pthread_mutex_t net_mutex = PTHREAD_MUTEX_INITIALIZER;
static int  net_users;
static u32 *net_buf;

Result net_acquire(void)
{
   Result r = 0;
   pthread_mutex_lock(&net_mutex);
   if (!net_users)
   {
      net_buf = (u32*)memalign(0x1000, SOC_SIZE);
      if (!net_buf)
         r = MAKERESULT(RL_FATAL, RS_OUTOFRESOURCE, RM_APPLICATION, RD_OUT_OF_MEMORY);
      else if (R_FAILED(r = socInit(net_buf, SOC_SIZE)))
      {
         free(net_buf);
         net_buf = NULL;
      }
   }
   if (R_SUCCEEDED(r))
      net_users++;
   pthread_mutex_unlock(&net_mutex);
   return r;
}

void net_release(void)
{
   pthread_mutex_lock(&net_mutex);
   if (net_users && !--net_users)
   {
      socExit();
      free(net_buf);
      net_buf = NULL;
   }
   pthread_mutex_unlock(&net_mutex);
}
