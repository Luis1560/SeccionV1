using System;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using SeccionV1.Models.DsSATableAdapters;

namespace SeccionV1.Controllers
{
    public class ControllerUser
    {
        public bool LoginUser(string user, string pass)
        {
            try
            {
                using ( usersTableAdapter usrs = new usersTableAdapter())
                {
                    var filaUser = usrs.GetDataByUser(user.Trim().ToLower());
                    if (filaUser.Rows.Count > 0)
                    {
                        string encryptPass = filaUser.Rows[0]["pass"].ToString();

                        AESCryptography aES = new AESCryptography();
                        try
                        {
                            string uncriptedPass = aES.Decrypt(encryptPass);
                            if (uncriptedPass == pass && filaUser.Rows[0]["nombre"].ToString()==user)
                            {
                                return true;
                            }
                        }
                        catch (FormatException)
                        {

                            return false;
                        }
                    }
                }
            }
            catch (Exception)
            {

                throw;
            }
            return false;
        }

        public void AddUser(string user, string pass)
        {
            try
            {
                using (usersTableAdapter users = new usersTableAdapter())
                {
                    users.Insert1(user, pass);
                }
            }
            catch (Exception ex)
            {

                throw new Exception("Error al agregar el usuario" + ex.Message);
            }
        }
    }
}