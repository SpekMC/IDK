// PruebaJVM.java
// Blanco de prueba para el attach JNI: imprime su pid y se queda vivo.
// Uso: javac PruebaJVM.java && javaw PruebaJVM

public class PruebaJVM
{
    public static void main(String[] args) throws Exception
    {
        long pid = ProcessHandle.current().pid();
        System.out.println("JVM viva, pid " + pid);
        Thread.sleep(600_000);
    }
}
